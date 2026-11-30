package nexus

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// developerTokenEnv holds an already-issued Nexus session token, supplied
	// directly instead of through the CLI's credentials file. Not a Keycloak
	// token and never a refresh token.
	developerTokenEnv = "WESTYX_DEV_TOKEN" //nolint:gosec // G101: an environment variable name, not a credential

	// The Westyx CLI writes <os.UserConfigDir()>/westyx/dev-credentials.json at
	// mode 0600 inside a 0700 directory.
	devCredentialsDirName  = "westyx"
	devCredentialsFileName = "dev-credentials.json"

	// devCredentialsVersion is the only file version this reader accepts.
	devCredentialsVersion = 1

	// maxDevCredentialsBytes bounds the credentials-file read.
	maxDevCredentialsBytes = 1 << 20

	// developerTokenNominalTTL is how long a WESTYX_DEV_TOKEN whose exp claim
	// cannot be read is treated as valid. The refresh that follows re-reads the
	// variable and touches no network, so a short window costs nothing.
	developerTokenNominalTTL = time.Hour
)

// errNoDeveloperCredential reports that no developer credential exists at all:
// no WESTYX_DEV_TOKEN and no matching entry in the CLI's file. Auto-detection
// treats it as "this provider did not match"; every other error is a real
// problem and is reported.
var errNoDeveloperCredential = errors.New("nexus: no developer credential")

// devCredential is one entry of the CLI's dev-credentials.json. Only the fields
// the SDK acts on are kept; the file's other keys are ignored so a newer CLI can
// add fields without breaking this reader.
//
// The tags are a cross-repo contract with the CLI's devcreds.Entry.
type devCredential struct {
	ServiceID   string    `json:"service_id"`
	ServiceName string    `json:"service_name"`
	Endpoint    string    `json:"endpoint"`
	Token       string    `json:"token"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type devCredentialsFile struct {
	Version     int             `json:"version"`
	Credentials []devCredential `json:"credentials"`
}

// developerSourceFor resolves the developer credential for target and returns a
// source that re-resolves it on every refresh. dir overrides the OS config
// directory; "" means the real one.
func developerSourceFor(dir string, target ExchangeTarget) (directSessionFunc, error) {
	if dir == "" {
		if d, err := os.UserConfigDir(); err == nil {
			dir = d
		}
	}
	// Probe once so construction fails where the mistake is, rather than on the
	// first request.
	if _, err := resolveDeveloperSession(dir, target); err != nil {
		return nil, err
	}
	return func(_ context.Context) (*session, error) {
		return resolveDeveloperSession(dir, target)
	}, nil
}

// resolveDeveloperSession returns the session for target: WESTYX_DEV_TOKEN when
// set, otherwise the unexpired entry of the CLI's credentials file whose
// endpoint matches. An expired match is reported with the command that renews
// it.
func resolveDeveloperSession(dir string, target ExchangeTarget) (*session, error) {
	// A credential is usable only if it outlives the pre-emptive refresh window.
	// One that expires inside it is treated as expiring-soon by the very next
	// request, which re-resolves this source, finds the same credential, and
	// installs it again - a re-read per request with no message to the developer.
	usableAfter := time.Now().Add(sessionRefreshWindow)

	// WESTYX_DEV_TOKEN wins over the file when it is set at all.
	envSession, err := envTokenSession(usableAfter)
	if err != nil {
		return nil, err
	}
	if envSession != nil {
		return envSession, nil
	}

	if dir == "" {
		return nil, errNoDeveloperCredential
	}
	path := filepath.Join(dir, devCredentialsDirName, devCredentialsFileName)
	creds, err := readDevCredentials(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoDeveloperCredential
	}
	if err != nil {
		return nil, fmt.Errorf("%w: reading %s: %w", ErrWIFNotConfigured, path, err)
	}
	return selectCredential(creds, targetOrigin(target), usableAfter, path)
}

// envTokenSession resolves WESTYX_DEV_TOKEN, returning (nil, nil) when the variable
// is unset - the only case in which the caller falls through to the credentials
// file.
func envTokenSession(usableAfter time.Time) (*session, error) {
	token := strings.TrimSpace(os.Getenv(developerTokenEnv))
	if token == "" {
		return nil, nil
	}
	expires, ok := jwtExpiry(token)
	switch {
	case !ok:
		// A token whose exp cannot be read gets a short nominal lifetime; the
		// refresh that follows re-reads the variable and touches no network.
		expires = time.Now().Add(developerTokenNominalTTL)
	case !usableAfter.Before(expires):
		return nil, fmt.Errorf("%w: the session token in %s expires at %s, within the %s the SDK refreshes ahead of - set a current one, or unset it and run 'westyx dev setup' to use the credentials file",
			ErrWIFNotConfigured, developerTokenEnv, expires.UTC().Format(time.RFC3339), sessionRefreshWindow)
	}
	return &session{token: token, expires: expires, wifProvider: WIFProviderDeveloper}, nil
}

// selectCredential picks the entry for serverID that outlives the refresh window.
// An entry that matches but expires too soon is reported with the renew command,
// because "no credential" would send the developer looking in the wrong place.
func selectCredential(creds []devCredential, base string, usableAfter time.Time, path string) (*session, error) {
	var expired *devCredential
	for i := range creds {
		c := &creds[i]
		if c.Token == "" || !sameOrigin(c.Endpoint, base) {
			continue
		}
		if usableAfter.Before(c.ExpiresAt) {
			return &session{token: c.Token, expires: c.ExpiresAt, wifProvider: WIFProviderDeveloper}, nil
		}
		if expired == nil || c.ExpiresAt.After(expired.ExpiresAt) {
			expired = c
		}
	}
	if expired == nil {
		return nil, errNoDeveloperCredential
	}
	return nil, fmt.Errorf("%w: the developer credentials for %q in %s expire at %s, within the %s the SDK refreshes ahead of - run 'westyx dev setup --service=%s' to renew them",
		ErrWIFNotConfigured, expired.ServiceName, path, expired.ExpiresAt.UTC().Format(time.RFC3339), sessionRefreshWindow, expired.ServiceName)
}

// targetOrigin is the client's base URL, or for a target built without one, the
// https origin of its server id.
func targetOrigin(target ExchangeTarget) string {
	if target.BaseURL != "" {
		return target.BaseURL
	}
	return "https://" + target.ServerID
}

// sameOrigin reports whether a credentials-file endpoint names the same origin as
// the client's base URL: the same scheme, the same host ignoring case, and the same
// port once each side's default port is filled in. The path is ignored. An entry
// written without a scheme is taken as https, which is what the CLI writes.
//
// The scheme is part of the match because the token travels to whatever the client
// talks to: an entry stored for https must not be sent over plain http, even to the
// same host.
func sameOrigin(entryEndpoint, base string) bool {
	es, eh, ep, ok := originOf(entryEndpoint)
	if !ok {
		return false
	}
	bs, bh, bp, ok := originOf(base)
	if !ok {
		return false
	}
	return es == bs && eh == bh && ep == bp
}

// originOf splits an endpoint into lowercased scheme and host and an explicit
// port, a bare authority being read as https.
func originOf(raw string) (scheme, host, port string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", false
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", "", "", false
	}
	scheme = strings.ToLower(u.Scheme)
	port = u.Port()
	switch {
	case port == "" && scheme == "https":
		port = "443"
	case port == "" && scheme == "http":
		port = "80"
	case port == "":
		return "", "", "", false
	}
	return scheme, strings.ToLower(u.Hostname()), port, true
}

// jwtExpiry reads the exp claim of an unverified JWT. The token is not trusted
// here - Nexus verifies it - and the value is used only to schedule a re-read,
// so a token whose expiry cannot be read is simply given a short nominal
// lifetime.
func jwtExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		if payload, err = base64.URLEncoding.DecodeString(parts[1]); err != nil {
			return time.Time{}, false
		}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp <= 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0), true
}

// readDevCredentials opens the CLI's credentials file, refuses it if another
// local user could read it, and parses it. The mode is taken from the open file
// descriptor, not from a separate stat, so the file checked is the file read.
func readDevCredentials(path string) ([]devCredential, error) {
	// O_NOFOLLOW: the CLI writes a regular file here, never a link; O_NONBLOCK (in
	// openCredentialFile): a FIFO is refused by the check below instead of blocking.
	f, err := openCredentialFile(path, oNoFollow)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if err := checkCredentialFileMode(path, fi.Mode()); err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(f, maxDevCredentialsBytes))
	if err != nil {
		return nil, err
	}
	creds, err := parseDevCredentials(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return creds, nil
}

// parseDevCredentials decodes the credentials file the Westyx CLI writes.
//
// Unknown keys are ignored - deliberately, so a field a newer CLI adds does not
// break an older SDK. Do not add DisallowUnknownFields.
func parseDevCredentials(data []byte) ([]devCredential, error) {
	var f devCredentialsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%w - run 'westyx dev setup' to rewrite it", err)
	}
	switch {
	case f.Version > devCredentialsVersion:
		// The CLI is ahead of the SDK. Re-running it would write the same version
		// again, so the action is to upgrade the SDK.
		return nil, fmt.Errorf("file version %d is newer than version %d, which is the version this SDK reads - upgrade the SDK",
			f.Version, devCredentialsVersion)
	case f.Version != devCredentialsVersion:
		// Includes a missing version key, which decodes as 0. That is a file no
		// CLI wrote, so rewriting it is the fix.
		return nil, fmt.Errorf("file version %d is not version %d, which is the version this SDK reads - run 'westyx dev setup' to rewrite it",
			f.Version, devCredentialsVersion)
	}
	return f.Credentials, nil
}
