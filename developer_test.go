package nexus

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// writeDevCredentials writes contents where the Westyx CLI writes its
// credentials file, relative to a fake config directory, with the modes the CLI
// uses.
func writeDevCredentials(t *testing.T, dir, contents string) string {
	t.Helper()
	sub := filepath.Join(dir, devCredentialsDirName)
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sub, devCredentialsFileName)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// devJWT builds an unsigned token of the right shape carrying an exp claim.
// Only the payload segment is ever read, and never for authentication.
func devJWT(t *testing.T, exp time.Time) string {
	t.Helper()
	payload := base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, `{"exp":%d}`, exp.Unix()))
	return "eyJhbGciOiJSUzI1NiJ9." + payload + ".signature"
}

// credentialsJSON renders a one-entry credentials file for endpoint.
func credentialsJSON(serviceName, endpoint, token string, expires time.Time) string {
	return fmt.Sprintf(`{
  "version": 1,
  "credentials": [
    {
      "service_id": "c3d4e5f6-a7b8-9012-cdef-123456789012",
      "service_name": %q,
      "tenant_id": "11111111-2222-3333-4444-555555555555",
      "project_id": "66666666-7777-8888-9999-000000000000",
      "endpoint": %q,
      "token": %q,
      "expires_at": %q,
      "environments": ["develop"]
    }
  ]
}
`, serviceName, endpoint, token, expires.Format(time.RFC3339Nano))
}

// noEnvToken clears WESTYX_DEV_TOKEN so a variable set on the machine running
// the suite cannot pre-empt the credentials-file path under test.
func noEnvToken(t *testing.T) {
	t.Helper()
	t.Setenv(developerTokenEnv, "")
}

// cloudMetadataAnswers reports whether a cloud metadata server responds here.
// Probed once per process; both probes are cheap when the endpoints are absent.
var cloudMetadataAnswers = sync.OnceValue(func() bool {
	meta := newMetadataClient()
	return probeMetadata(context.Background(), meta, gcpProbeURL, "Metadata-Flavor", "Google") ||
		probeMetadata(context.Background(), meta, azureProbeURL, "Metadata", "true")
})

// skipIfCloudMetadataAnswers skips a test that asserts auto-detection falls
// through to the developer provider. On a GCE or Azure instance - which the CI
// runner may well be - an earlier probe legitimately matches first, and that is
// the ordering working, not failing.
func skipIfCloudMetadataAnswers(t *testing.T) {
	t.Helper()
	if cloudMetadataAnswers() {
		t.Skip("a cloud metadata server answers here, so auto-detection correctly stops before the developer provider")
	}
}

// ── developerSourceFor / resolveDeveloperSession: discovery ──────────────────

func TestResolveDeveloperSession_EnvTokenWinsOverTheFile(t *testing.T) {
	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("svc", "https://host.westyx.dev", "from-file", time.Now().Add(time.Hour)))
	t.Setenv(developerTokenEnv, devJWT(t, time.Now().Add(30*time.Minute)))

	s, err := resolveDeveloperSession(dir, ExchangeTarget{ServerID: "host.westyx.dev"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s.token == "from-file" {
		t.Fatal("the credentials file was used even though WESTYX_DEV_TOKEN was set")
	}
	if s.wifProvider != WIFProviderDeveloper {
		t.Fatalf("provider = %q", s.wifProvider)
	}
}

func TestResolveDeveloperSession_ExpiredEnvTokenIsRefused(t *testing.T) {
	expired := time.Now().Add(-time.Minute)
	t.Setenv(developerTokenEnv, devJWT(t, expired))

	_, err := resolveDeveloperSession(t.TempDir(), ExchangeTarget{ServerID: "host.westyx.dev"})
	if !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("expected ErrWIFNotConfigured, got %v", err)
	}
	if !strings.Contains(err.Error(), developerTokenEnv) {
		t.Fatalf("the error must name the variable that holds the stale token: %v", err)
	}
}

func TestResolveDeveloperSession_UnreadableEnvTokenGetsTheNominalTTL(t *testing.T) {
	// Three segments, but the payload is neither base64 nor JSON: the expiry
	// cannot be read, so the token is given a short nominal lifetime rather than
	// being rejected. Nexus is what actually validates it.
	t.Setenv(developerTokenEnv, "header.!!!not-base64!!!.signature")

	before := time.Now()
	s, err := resolveDeveloperSession(t.TempDir(), ExchangeTarget{ServerID: "host.westyx.dev"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	lower, upper := before.Add(developerTokenNominalTTL), time.Now().Add(developerTokenNominalTTL)
	if s.expires.Before(lower) || s.expires.After(upper) {
		t.Fatalf("expires = %s, want the nominal TTL window [%s, %s]", s.expires, lower, upper)
	}
}

func TestResolveDeveloperSession_MatchesTheEndpointHost(t *testing.T) {
	for name, tc := range map[string]struct {
		entryEndpoint string
		serverID      string
		wantMatch     bool
	}{
		"scheme stripped":  {"https://host.westyx.dev", "host.westyx.dev", true},
		"trailing slash":   {"https://host.westyx.dev/", "host.westyx.dev", true},
		"path ignored":     {"https://host.westyx.dev/v1", "host.westyx.dev", true},
		"case insensitive": {"https://HOST.westyx.dev", "host.westyx.dev", true},
		"no scheme":        {"host.westyx.dev", "host.westyx.dev", true},
		"different host":   {"https://other.westyx.dev", "host.westyx.dev", false},
	} {
		t.Run(name, func(t *testing.T) {
			noEnvToken(t)
			dir := t.TempDir()
			writeDevCredentials(t, dir, credentialsJSON("svc", tc.entryEndpoint, "the-token", time.Now().Add(time.Hour)))

			s, err := resolveDeveloperSession(dir, ExchangeTarget{ServerID: tc.serverID})
			switch {
			case tc.wantMatch && err != nil:
				t.Fatalf("expected a match, got %v", err)
			case tc.wantMatch && s.token != "the-token":
				t.Fatalf("token = %q", s.token)
			case !tc.wantMatch && !errors.Is(err, errNoDeveloperCredential):
				t.Fatalf("expected errNoDeveloperCredential, got %v", err)
			}
		})
	}
}

func TestResolveDeveloperSession_ExpiredEntryNamesTheRenewCommand(t *testing.T) {
	noEnvToken(t)
	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("payments-service", "https://host.westyx.dev", "stale", time.Now().Add(-time.Hour)))

	_, err := resolveDeveloperSession(dir, ExchangeTarget{ServerID: "host.westyx.dev"})
	if !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("expected ErrWIFNotConfigured, got %v", err)
	}
	for _, want := range []string{"payments-service", "westyx dev setup --service=payments-service"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the expiry error must contain %q, got: %v", want, err)
		}
	}
}

func TestResolveDeveloperSession_LiveEntryWinsOverAnExpiredOne(t *testing.T) {
	noEnvToken(t)
	dir := t.TempDir()
	writeDevCredentials(t, dir, fmt.Sprintf(`{
  "version": 1,
  "credentials": [
    {"service_name": "svc", "endpoint": "https://host.westyx.dev", "token": "stale", "expires_at": %q},
    {"service_name": "svc", "endpoint": "https://host.westyx.dev", "token": "live",  "expires_at": %q}
  ]
}`, time.Now().Add(-time.Hour).Format(time.RFC3339), time.Now().Add(time.Hour).Format(time.RFC3339)))

	s, err := resolveDeveloperSession(dir, ExchangeTarget{ServerID: "host.westyx.dev"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s.token != "live" {
		t.Fatalf("token = %q, want the unexpired entry", s.token)
	}
}

func TestResolveDeveloperSession_NoFileAtAll(t *testing.T) {
	noEnvToken(t)
	_, err := resolveDeveloperSession(t.TempDir(), ExchangeTarget{ServerID: "host.westyx.dev"})
	if !errors.Is(err, errNoDeveloperCredential) {
		t.Fatalf("expected errNoDeveloperCredential, got %v", err)
	}
}

// TestDeveloperSourceFor_PicksUpARenewedCredential is the property that makes
// "westyx dev setup" take effect in an application that is already running: the
// source re-reads the file on every refresh rather than capturing the token.
func TestDeveloperSourceFor_PicksUpARenewedCredential(t *testing.T) {
	noEnvToken(t)
	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("svc", "https://host.westyx.dev", "first", time.Now().Add(time.Hour)))

	src, err := developerSourceFor(dir, ExchangeTarget{ServerID: "host.westyx.dev"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	s, err := src(context.Background())
	if err != nil || s.token != "first" {
		t.Fatalf("token = %q err = %v", s.token, err)
	}

	writeDevCredentials(t, dir, credentialsJSON("svc", "https://host.westyx.dev", "second", time.Now().Add(2*time.Hour)))
	s, err = src(context.Background())
	if err != nil {
		t.Fatalf("unexpected error after renewal: %v", err)
	}
	if s.token != "second" {
		t.Fatalf("token = %q, want the renewed credential without a restart", s.token)
	}
}

// ── readDevCredentials: the file must not be readable by other local users ───

func TestReadDevCredentials_RefusesAWorldReadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows expresses file access through ACLs, which fs.FileMode does not represent")
	}
	noEnvToken(t)
	dir := t.TempDir()
	path := writeDevCredentials(t, dir, credentialsJSON("svc", "https://host.westyx.dev", "the-token", time.Now().Add(time.Hour)))

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := resolveDeveloperSession(dir, ExchangeTarget{ServerID: "host.westyx.dev"})
	if err == nil {
		t.Fatal("a credentials file other local users can read must be refused")
	}
	if !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("the error must say how to fix it: %v", err)
	}
	// A refusal is a real problem, not "this provider did not match" - otherwise
	// auto-detection would step over it silently.
	if errors.Is(err, errNoDeveloperCredential) {
		t.Fatal("a wrong-mode file must not be reported as an absent credential")
	}

	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveDeveloperSession(dir, ExchangeTarget{ServerID: "host.westyx.dev"}); err != nil {
		t.Fatalf("0600 must be accepted: %v", err)
	}
}

// ── parseDevCredentials: the decode contract with the Westyx CLI ─────────────

// TestParseDevCredentials_GoldenFile decodes the file the CLI's own Save
// produces. The SDK cannot import the CLI's internal devcreds package, so the
// struct in developer.go is a hand-maintained copy of a cross-repo contract and
// this fixture is what catches the CLI renaming a key.
//
// The token values are placeholders rather than JWT-shaped strings: nothing
// reads the file's token as a JWT (only WESTYX_DEV_TOKEN goes through
// jwtExpiry), and a realistic-looking one trips every secret scanner.
func TestParseDevCredentials_GoldenFile(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "dev-credentials.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	creds, err := parseDevCredentials(data)
	if err != nil {
		t.Fatalf("the CLI's own output must decode: %v", err)
	}
	if len(creds) != 2 {
		t.Fatalf("got %d entries, want 2", len(creds))
	}

	first := creds[0]
	if first.ServiceID != "c3d4e5f6-a7b8-9012-cdef-123456789012" {
		t.Errorf("service_id = %q", first.ServiceID)
	}
	if first.ServiceName != "my-backend-api-1" {
		t.Errorf("service_name = %q", first.ServiceName)
	}
	if first.Endpoint != "https://swift-ocean-a5rx7.westyx.dev" {
		t.Errorf("endpoint = %q", first.Endpoint)
	}
	if first.Token != "placeholder-header.placeholder-payload-1.placeholder-signature" {
		t.Errorf("token = %q", first.Token)
	}
	wantFirst := time.Date(2026, 8, 7, 18, 0, 0, 0, time.FixedZone("", 2*60*60))
	if !first.ExpiresAt.Equal(wantFirst) {
		t.Errorf("expires_at = %s, want %s", first.ExpiresAt, wantFirst)
	}

	second := creds[1]
	if second.ServiceName != "payments-service" {
		t.Errorf("service_name = %q", second.ServiceName)
	}
	if second.Endpoint != "https://bold-river-9xk2m.westyx.dev" {
		t.Errorf("endpoint = %q", second.Endpoint)
	}
	wantSecond := time.Date(2026, 8, 6, 22, 0, 0, 0, time.UTC)
	if !second.ExpiresAt.Equal(wantSecond) {
		t.Errorf("expires_at = %s, want %s", second.ExpiresAt, wantSecond)
	}
}

func TestParseDevCredentials_Accepts(t *testing.T) {
	for name, tc := range map[string]struct {
		body      string
		wantToken string
		// wantExpiry, when set, is the instant expires_at must decode to. Every
		// case asserts exactly that, so the expectation is a value rather than a
		// closure per case.
		wantExpiry time.Time
	}{
		// The CLI marshals a time.Time, which keeps the writer's offset and may
		// carry fractional seconds. All three forms have to decode to the right
		// instant, which is why the field is a time.Time and never a string the
		// SDK compares.
		"expires_at in UTC": {
			body:       `{"version":1,"credentials":[{"token":"t","expires_at":"2026-08-06T22:00:00Z"}]}`,
			wantToken:  "t",
			wantExpiry: time.Date(2026, 8, 6, 22, 0, 0, 0, time.UTC),
		},
		"expires_at with a +02:00 offset": {
			body:       `{"version":1,"credentials":[{"token":"t","expires_at":"2026-08-07T18:00:00+02:00"}]}`,
			wantToken:  "t",
			wantExpiry: time.Date(2026, 8, 7, 16, 0, 0, 0, time.UTC),
		},
		"expires_at with fractional seconds": {
			body:       `{"version":1,"credentials":[{"token":"t","expires_at":"2026-08-07T18:00:00.123456789+02:00"}]}`,
			wantToken:  "t",
			wantExpiry: time.Date(2026, 8, 7, 16, 0, 0, 123456789, time.UTC),
		},
		"environments null": {
			body:      `{"version":1,"credentials":[{"token":"t","environments":null}]}`,
			wantToken: "t",
		},
		"environments empty": {
			body:      `{"version":1,"credentials":[{"token":"t","environments":[]}]}`,
			wantToken: "t",
		},
		"empty tenant id": {
			body:      `{"version":1,"credentials":[{"token":"t","tenant_id":""}]}`,
			wantToken: "t",
		},
		// Forward compatibility: a newer CLI adding a field must not break an
		// older SDK. This is the regression test for the deliberate absence of
		// Decoder.DisallowUnknownFields - do not add it.
		"unknown keys are ignored": {
			body:      `{"version":1,"future_top_level":true,"credentials":[{"token":"t","future_field":42}]}`,
			wantToken: "t",
		},
	} {
		t.Run(name, func(t *testing.T) {
			creds, err := parseDevCredentials([]byte(tc.body))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(creds) != 1 || creds[0].Token != tc.wantToken {
				t.Fatalf("got %+v", creds)
			}
			if !tc.wantExpiry.IsZero() && !creds[0].ExpiresAt.Equal(tc.wantExpiry) {
				t.Errorf("expires_at = %s, want the instant %s", creds[0].ExpiresAt, tc.wantExpiry)
			}
		})
	}
}

func TestParseDevCredentials_Rejects(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		wantMsg string
	}{
		// A version this reader does not know means the CLI is ahead of the SDK,
		// so rewriting the file would produce the same version again - the action
		// is to upgrade the SDK, not to re-run the CLI.
		"a newer file version": {
			body:    `{"version":2,"credentials":[]}`,
			wantMsg: "upgrade the SDK",
		},
		// A missing version key decodes as 0, which is a file no CLI wrote -
		// re-running the CLI is what fixes it, unlike a version from the future.
		"no version key at all": {
			body:    `{"credentials":[]}`,
			wantMsg: "run 'westyx dev setup' to rewrite it",
		},
		"malformed json": {
			body:    `{"version":1,"credentials":[`,
			wantMsg: "run 'westyx dev setup' to rewrite it",
		},
		"expires_at is not a timestamp": {
			body:    `{"version":1,"credentials":[{"token":"t","expires_at":"tomorrow"}]}`,
			wantMsg: "run 'westyx dev setup' to rewrite it",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseDevCredentials([]byte(tc.body))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("error must contain %q, got: %v", tc.wantMsg, err)
			}
		})
	}
}

// ── end to end: the developer provider never calls the exchange endpoint ─────

// TestDeveloperProvider_EndToEnd_NoTokenExchange is the provider's single most
// important property: the Westyx CLI already performed the exchange, so the SDK
// sends the session straight through and POSTs nothing.
//
// The fixture carries a real future expiry rather than a pinned clock: the
// client checks session expiry against the wall clock, so a fixture built from a
// fake clock would pass in the morning and fail in the afternoon.
func TestDeveloperProvider_EndToEnd_NoTokenExchange(t *testing.T) {
	noEnvToken(t)
	const token = "session-jwt-from-the-cli"

	var gotAuth, gotAPIKey string
	mux := http.NewServeMux()
	mux.HandleFunc(tokenExchangePath, func(w http.ResponseWriter, _ *http.Request) {
		t.Errorf("the developer provider must never call %s - the CLI already exchanged the credential", tokenExchangePath)
		w.WriteHeader(http.StatusInternalServerError)
	})
	mux.HandleFunc(syncPath, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get(headerAuth)
		gotAPIKey = r.Header.Get(headerAPIKey)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"synced_at": time.Now(), "key_type": "sk", "service_kind": "backend",
			"configs": map[string]any{}, "secrets": map[string]any{}, "flags": map[string]any{},
		})
	})
	mux.HandleFunc(streamPath, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("my-backend-api-1", srv.URL, token, time.Now().Add(8*time.Hour)))

	client, err := NewClient(context.Background(), Config{
		BaseURL:               srv.URL,
		HTTPClient:            srv.Client(),
		WIF:                   &WIFConfig{Enabled: true, Provider: WIFProviderDeveloper},
		testDevCredentialsDir: dir,
	})
	if err != nil {
		t.Fatalf("NewClient with a developer credential failed: %v", err)
	}
	defer client.Close() //nolint:errcheck

	if want := "Bearer " + token; gotAuth != want {
		t.Errorf("Authorization = %q, want %q", gotAuth, want)
	}
	if gotAPIKey != "" {
		t.Errorf("%s = %q, want no API key on a WIF client", headerAPIKey, gotAPIKey)
	}
}

// TestDeveloperProvider_EndToEnd_Ambient is the consumer-facing promise:
// WIFConfig{Enabled: true} is the whole configuration, on a laptop exactly as in
// a cluster. It is separate from the test above so that one stays deterministic
// on a cloud runner, where an earlier probe would legitimately match first.
func TestDeveloperProvider_EndToEnd_Ambient(t *testing.T) {
	skipIfCloudMetadataAnswers(t)
	noEnvToken(t)
	t.Setenv(awsTokenEnv, "")
	t.Setenv(azureFederatedTokenEnv, "")

	const token = "session-jwt-from-the-cli"
	var gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc(tokenExchangePath, func(w http.ResponseWriter, _ *http.Request) {
		t.Errorf("the developer provider must never call %s", tokenExchangePath)
		w.WriteHeader(http.StatusInternalServerError)
	})
	mux.HandleFunc(syncPath, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get(headerAuth)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"synced_at": time.Now(), "key_type": "sk", "service_kind": "backend",
			"configs": map[string]any{}, "secrets": map[string]any{}, "flags": map[string]any{},
		})
	})
	mux.HandleFunc(streamPath, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("my-backend-api-1", srv.URL, token, time.Now().Add(8*time.Hour)))

	client, err := NewClient(context.Background(), Config{
		BaseURL:               srv.URL,
		HTTPClient:            srv.Client(),
		WIF:                   &WIFConfig{Enabled: true},
		testDevCredentialsDir: dir,
	})
	if err != nil {
		t.Fatalf("ambient discovery failed: %v", err)
	}
	defer client.Close() //nolint:errcheck

	if want := "Bearer " + token; gotAuth != want {
		t.Errorf("Authorization = %q, want %q", gotAuth, want)
	}
}

// TestDeveloperProvider_EndpointFromTheEnvironment is what `westyx dev run`
// relies on: no endpoint and no key in the code, the variable names the service,
// and the credential for that endpoint is found by the same host match.
func TestDeveloperProvider_EndpointFromTheEnvironment(t *testing.T) {
	noEnvToken(t)
	const token = "session-for-the-env-endpoint"
	var gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc(syncPath, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get(headerAuth)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"synced_at": time.Now(), "key_type": "sk", "service_kind": "backend",
			"configs": map[string]any{}, "secrets": map[string]any{}, "flags": map[string]any{},
		})
	})
	mux.HandleFunc(streamPath, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("my-backend-api-1", srv.URL+"/", token, time.Now().Add(8*time.Hour)))
	t.Setenv(ServiceEndpointEnv, srv.URL)

	client, err := NewClient(context.Background(), Config{
		HTTPClient:            srv.Client(),
		WIF:                   &WIFConfig{Enabled: true, Provider: WIFProviderDeveloper},
		testDevCredentialsDir: dir,
	})
	if err != nil {
		t.Fatalf("NewClient with the endpoint from %s failed: %v", ServiceEndpointEnv, err)
	}
	defer client.Close() //nolint:errcheck

	if want := "Bearer " + token; gotAuth != want {
		t.Errorf("Authorization = %q, want %q", gotAuth, want)
	}
}

// The endpoint match must ignore a written-out default port, which no client
// sends in a Host header, while still separating two local services on real
// ports. Measured before the fix: both :443 rows were false, so a valid
// credential was reported missing.
func TestResolveDeveloperSession_DefaultPortIsNotAnEndpointDifference(t *testing.T) {
	for name, tc := range map[string]struct {
		entryEndpoint string
		serverID      string
		wantMatch     bool
	}{
		"explicit :443 in the entry":   {"https://host.westyx.dev:443", "host.westyx.dev", true},
		"explicit :443 in the client":  {"https://host.westyx.dev", "host.westyx.dev:443", true},
		"explicit :443 on both sides":  {"https://host.westyx.dev:443", "host.westyx.dev:443", true},
		"explicit :80 over http":       {"http://host.westyx.dev:80", "host.westyx.dev", false}, // another origin than https
		"two real ports differ":        {"https://127.0.0.1:8443", "127.0.0.1:9443", false},
		"a real port against none":     {"https://127.0.0.1:8443", "127.0.0.1", false},
		"same real port on both sides": {"https://127.0.0.1:8443", "127.0.0.1:8443", true},
	} {
		t.Run(name, func(t *testing.T) {
			noEnvToken(t)
			dir := t.TempDir()
			writeDevCredentials(t, dir, credentialsJSON("svc", tc.entryEndpoint, "the-token", time.Now().Add(time.Hour)))

			s, err := resolveDeveloperSession(dir, ExchangeTarget{ServerID: tc.serverID})
			switch {
			case tc.wantMatch && err != nil:
				t.Fatalf("expected a match, got %v", err)
			case tc.wantMatch && s.token != "the-token":
				t.Fatalf("token = %q", s.token)
			case !tc.wantMatch && !errors.Is(err, errNoDeveloperCredential):
				t.Fatalf("expected errNoDeveloperCredential, got %v", err)
			}
		})
	}
}

// An entry that expires inside the pre-emptive refresh window is refused rather
// than installed. Accepting one made the next request see it as expiring-soon,
// which forced a refresh, re-read the file, found the same entry and installed it
// again - a filesystem read per request with no message to the developer.
func TestResolveDeveloperSession_RefusesAnEntryInsideTheRefreshWindow(t *testing.T) {
	noEnvToken(t)
	dir := t.TempDir()
	expires := time.Now().Add(sessionRefreshWindow / 2)
	writeDevCredentials(t, dir, credentialsJSON("checkout", "https://host.westyx.dev", "the-token", expires))

	_, err := resolveDeveloperSession(dir, ExchangeTarget{ServerID: "host.westyx.dev"})
	if err == nil {
		t.Fatal("an entry expiring inside the refresh window was accepted")
	}
	if !errors.Is(err, ErrWIFNotConfigured) {
		t.Errorf("err = %v, want it to wrap ErrWIFNotConfigured", err)
	}
	for _, want := range []string{"checkout", "westyx dev setup --service=checkout", sessionRefreshWindow.String()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should name %q: %v", want, err)
		}
	}
}

// An entry comfortably outside the window is still accepted - the guard must not
// have become a blanket refusal.
func TestResolveDeveloperSession_AcceptsAnEntryOutsideTheRefreshWindow(t *testing.T) {
	noEnvToken(t)
	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("svc", "https://host.westyx.dev", "the-token",
		time.Now().Add(sessionRefreshWindow+time.Minute)))

	s, err := resolveDeveloperSession(dir, ExchangeTarget{ServerID: "host.westyx.dev"})
	if err != nil {
		t.Fatalf("expected the entry to be accepted: %v", err)
	}
	s.issued = time.Now()
	if s.needsRefresh(time.Now()) {
		t.Error("the accepted session is already expiring-soon, which is the loop this guard prevents")
	}
}

// The same window applies to WESTYX_DEV_TOKEN: its re-read is cheaper than a file
// read, but the refresh path it triggers is the same one.
func TestResolveDeveloperSession_EnvTokenInsideTheRefreshWindowIsRefused(t *testing.T) {
	t.Setenv(developerTokenEnv, devJWT(t, time.Now().Add(sessionRefreshWindow/2)))

	_, err := resolveDeveloperSession(t.TempDir(), ExchangeTarget{ServerID: "host.westyx.dev"})
	if !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("err = %v, want it to wrap ErrWIFNotConfigured", err)
	}
	if !strings.Contains(err.Error(), developerTokenEnv) {
		t.Errorf("the error should name the variable: %v", err)
	}
}
