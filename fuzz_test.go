package nexus

// Fuzz targets for every parser in the SDK that reads bytes it does not control.
//
// Go's native fuzzing is the ecosystem's tool for exactly this, and each of these
// is hand-written rather than delegated to a library. A target asserts invariants
// rather than output: a parser must not panic, and where it reports success the
// value it returns has to be usable.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The SSE line classifier. A server controls these bytes completely.
func FuzzClassifySSELine(f *testing.F) {
	for _, seed := range []string{
		"", ":", ": keepalive", "event: config.updated", "event:flag.toggled",
		"event:", "data: {}", "id: 7", "retry: 1000", "event: \t x \t",
		"event:\x00", "\x00\x01\x02", strings.Repeat("event:", 1000),
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, line string) {
		kind, name := classifySSELine(line)
		if problem := sseClassificationProblem(line, kind, name); problem != "" {
			t.Fatal(problem)
		}
	})
}

// sseClassificationProblem returns "" when the classification of line is sound.
// Written as a pure check so the invariants read as a list rather than as nested
// branches inside the fuzz body.
func sseClassificationProblem(line string, kind sseLineKind, name string) string {
	switch kind {
	case sseLineEventEnd:
		if line != "" {
			return fmt.Sprintf("only a blank line ends an event, got %q", line)
		}
	case sseLineEventName:
		if !strings.HasPrefix(line, "event:") {
			return fmt.Sprintf("an event name came from a line that is not an event: field: %q", line)
		}
		if strings.TrimSpace(name) != name {
			return fmt.Sprintf("the event name is not trimmed: %q", name)
		}
	case sseLineIgnored:
		if line == "" {
			return "a blank line must end an event, not be ignored"
		}
	}
	return ""
}

// The whole read loop over a fuzzed stream body, driven with no connection: the
// scanner is what bounds a server's line length, and a fuzzed body is how that
// bound gets tested rather than assumed.
func FuzzReadSSELines(f *testing.F) {
	for _, seed := range []string{
		"event: config.updated\n\n",
		":keepalive\n\nevent: resync\n\n",
		"event: auth_expiring\n\n",
		"event: unknown.name\n\n",
		"\n\n\n\n",
		"event: config.updated\r\n\r\n",
		strings.Repeat("x", 70000) + "\n",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, body string) {
		// Dispatch only queues a sync on a worker nobody runs, so the whole loop -
		// parser, scanner bound and dispatch - runs without touching the network.
		discard := slog.New(slog.DiscardHandler)
		c := &Client{
			streamIdleTimeout: time.Minute,
			log:               discard,
			streamLog:         discard,
			wifLog:            discard,
			observer:          NoopStreamObserver{},
		}
		scanner := bufio.NewScanner(strings.NewReader(body))
		scanner.Buffer(make([]byte, 0, 4096), maxSSELineBytes)
		c.readSSELines(context.Background(), scanner, nil, &streamSyncWorker{c: c, wake: make(chan uint64, 1)}, 1)
	})
}

// The sync response, including configEntry's custom UnmarshalJSON - the one
// hand-written decoder on the read path.
func FuzzSyncResponseDecode(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`{"synced_at":"2026-01-01T00:00:00Z","key_type":"sk","service_kind":"backend","configs":{},"secrets":{},"flags":{}}`,
		`{"configs":{"a":{"value":1,"source":"service"}}}`,
		`{"configs":{"a":{"value":99999999999999999999999999,"source":"s"}}}`,
		`{"configs":{"a":{"value":null}}}`,
		`{"configs":{"a":{"value":{"nested":[1,2,{"deep":true}]}}}}`,
		`{"secrets":{"s":{"value":"v","version":1,"type":"file"}}}`,
		`{"flags":{"f":{"is_active":true}}}`,
		`{"configs":{"a":{"value":1e400}}}`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, body string) {
		var sr syncResponse
		dec := json.NewDecoder(io.LimitReader(strings.NewReader(body), maxResponseBytes))
		if err := dec.Decode(&sr); err != nil {
			return // a rejected body is a correct outcome
		}

		for key, entry := range sr.Configs {
			if problem := configEntryProblem(entry); problem != "" {
				t.Fatalf("config %q: %s", key, problem)
			}
		}
	})
}

// configEntryProblem returns "" when an accepted config entry is usable.
//
// Valid JSON is the whole invariant, deliberately. A magnitude no Go numeric type
// holds - 1e400, which this target's seed corpus contains - is valid JSON that
// json.Unmarshal into an `any` rejects, and the SDK is right to keep it: UseNumber
// preserves the decimal text, GetConfig hands back a json.Number, and GetConfigAs
// reports an error naming the key rather than a silently wrong number. Asserting
// decodability here would have been asserting the wrong thing.
func configEntryProblem(entry configEntry) string {
	if len(entry.Raw) == 0 {
		return ""
	}
	if !json.Valid(entry.Raw) {
		return fmt.Sprintf("kept raw bytes that are not valid JSON: %q", entry.Raw)
	}
	if entry.Value == nil && string(entry.Raw) != "null" {
		return fmt.Sprintf("kept raw bytes %q but decoded no value", entry.Raw)
	}
	return ""
}

// The credentials file the CLI writes. The SDK reads it from disk, so its bytes
// are outside this SDK's control even though they are not attacker-supplied.
func FuzzParseDevCredentials(f *testing.F) {
	for _, seed := range []string{
		`{"version":1,"credentials":[]}`,
		`{"version":1,"credentials":[{"service_name":"svc","endpoint":"https://x.westyx.dev","token":"t","expires_at":"2026-01-01T00:00:00Z"}]}`,
		`{"version":0}`, `{"version":2}`, `{}`, `[]`, `null`,
		`{"version":1,"credentials":[{"expires_at":"not-a-time"}]}`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, body string) {
		creds, err := parseDevCredentials([]byte(body))
		if err != nil {
			return
		}
		for _, c := range creds {
			if problem := selectionProblem(c, "svc.westyx.dev"); problem != "" {
				t.Fatal(problem)
			}
		}
	})
}

// selectionProblem returns "" when an entry's treatment for serverID is sound.
//
// The invariant is about *selection*, not about the entries: an endpoint the
// authority parser cannot read - " ", say - is a skip rather than a defect, which is
// exactly what the resolver does with it. What must hold is that an entry the
// resolver would select really does match the endpoint it was asked for.
func selectionProblem(c devCredential, serverID string) string {
	base := "https://" + serverID
	if c.Token == "" || !sameOrigin(c.Endpoint, base) {
		return ""
	}
	scheme, host, port, ok := originOf(c.Endpoint)
	if !ok || scheme != "https" || host != serverID || port != "443" {
		return fmt.Sprintf("an entry selected for %s has endpoint %q (origin %s://%s:%s, parsed %v)", base, c.Endpoint, scheme, host, port, ok)
	}
	return ""
}

// The unverified JWT expiry reader: base64 and JSON over a token the SDK does not
// validate, which is exactly the shape that needs fuzzing.
func FuzzJWTExpiry(f *testing.F) {
	for _, seed := range []string{
		"", "a.b.c", "a.b", "....",
		"eyJhbGciOiJub25lIn0.eyJleHAiOjE3NjcyMjU2MDB9.sig",
		"x." + strings.Repeat("A", 400) + ".y",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, token string) {
		expires, ok := jwtExpiry(token)
		if !ok {
			return
		}
		if expires.IsZero() {
			t.Fatal("jwtExpiry reported success with a zero time")
		}
		// The reader accepts only a positive exp claim, so the instant it returns
		// must be after the Unix epoch.
		if !expires.After(time.Unix(0, 0)) {
			t.Fatalf("jwtExpiry reported success with a non-positive exp: %s", expires)
		}
	})
}

// The endpoint comparison, which decides which developer credential is used.
func FuzzSameOrigin(f *testing.F) {
	f.Add("https://svc.westyx.dev", "https://svc.westyx.dev")
	f.Add("https://svc.westyx.dev:443", "https://svc.westyx.dev")
	f.Add("http://[::1]:8443/", "http://[::1]:8443")
	f.Add("", "")
	f.Add("://", "::::")

	f.Fuzz(func(t *testing.T, entry, base string) {
		// No panic; reflexive for anything that parses; and symmetric.
		if sameOrigin(entry, base) != sameOrigin(base, entry) {
			t.Fatalf("sameOrigin is not symmetric for %q, %q", entry, base)
		}
		if _, _, _, ok := originOf(entry); ok && !sameOrigin(entry, entry) {
			t.Fatalf("sameOrigin is not reflexive for %q", entry)
		}
	})
}

// The quarantine body and the Retry-After header, both server-controlled.
func FuzzParseQuarantineBody(f *testing.F) {
	for _, seed := range []string{
		`{"error":"quarantined","reason":"anomaly","expires_at":"2026-01-01T00:00:00Z"}`,
		`{"error":"quarantined"}`, `{}`, `not json`, `{"expires_at":"nope"}`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, body string) {
		reason, expires, ok := parseQuarantineBody([]byte(body))
		if !ok {
			return
		}
		if expires.IsZero() {
			t.Fatalf("a quarantine was accepted with a zero expiry (reason %q)", reason)
		}
	})
}

func FuzzParseRetryAfter(f *testing.F) {
	for _, seed := range []string{"", "0", "-1", "5", "120", "99999999999999999999", "Wed, 21 Oct 2026 07:28:00 GMT", " 5 "} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, header string) {
		d, ok := parseRetryAfter(header)
		if !ok {
			return
		}
		if d <= 0 {
			t.Fatalf("parseRetryAfter accepted a non-positive delay: %s", d)
		}
		if clamped := clampRetryAfter(d); clamped < 5*time.Second || clamped > 5*time.Minute {
			t.Fatalf("clampRetryAfter left %s outside [5s, 5m]: %s", d, clamped)
		}
	})
}

// X6: whatever endpoint is configured, an error about it never carries its
// userinfo, query string or fragment.
func FuzzResolveEndpointNeverEchoesSecrets(f *testing.F) {
	for _, seed := range []string{
		"https://us3r:p4ss@svc.westyx.dev", "https://svc.westyx.dev?t0ken=1", "https://svc.westyx.dev#fr4g",
		"http://us3r@svc.westyx.dev/p?q=1#f", "ftp://u:p@localhost", "https://svc.westyx.dev/%zz?s3cret",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _, err := resolveEndpoint(raw)
		if err == nil {
			return
		}
		msg := err.Error()
		u, perr := url.Parse(strings.TrimSpace(raw))
		if perr != nil {
			// Every unparseable endpoint gets the one fixed message, which names none of it.
			if _, _, ref := resolveEndpoint(":"); msg != ref.Error() {
				t.Fatalf("error %q for an unparseable endpoint differs from %q", msg, ref.Error())
			}
			return
		}
		// The error may show scheme, host and path - redactedEndpoint - and nothing
		// else of the input: with the credentials, query and fragment replaced by a
		// placeholder, the message must not change at all. Differential rather than a
		// substring search, which a secret like "frag" inside the message's own
		// "fragment" would trip.
		masked := maskURLSecrets(u, strings.Contains(raw, "#"))
		mu, merr := url.Parse(masked.String())
		if merr != nil || strings.TrimSpace(masked.String()) == "" ||
			mu.Scheme != u.Scheme || mu.Opaque != u.Opaque || mu.Host != u.Host || mu.Path != u.Path {
			return // re-serialising changed how the URL reads; nothing to compare
		}
		_, _, maskedErr := resolveEndpoint(masked.String())
		if maskedErr == nil {
			t.Fatalf("%q fails but its masked form %q passes", raw, masked.String())
		}
		if msg != maskedErr.Error() {
			t.Fatalf("error %q depends on the credentials, query or fragment (masked: %q)", msg, maskedErr.Error())
		}
	})
}

// maskURLSecrets replaces the userinfo, query and fragment of u with placeholders,
// keeping which of them are present. A bare "#" counts as a fragment, as it does
// for resolveEndpoint, so hasFragment comes from the raw input.
func maskURLSecrets(u *url.URL, hasFragment bool) *url.URL {
	c := *u
	if c.User != nil {
		if _, ok := c.User.Password(); ok {
			c.User = url.UserPassword("zz", "zz")
		} else {
			c.User = url.User("zz")
		}
	}
	if c.RawQuery != "" {
		c.RawQuery = "zz"
	}
	if hasFragment {
		c.Fragment, c.RawFragment = "zz", ""
	}
	return &c
}
