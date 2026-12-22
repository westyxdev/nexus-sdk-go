package nexus

// Regression tests: printing a client or its config must never print what
// authenticates it, through any channel Go offers.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	redactionAPIKey = "wxs_THE-API-KEY-000000000000000000000000000000000000000000000"
	redactionSecret = "s3cr3t-DB-PASSWORD"
)

// TestRendering_NoChannelLeaksTheCredential covers every channel the measurement
// found leaking, plus the two slog handlers.
//
// Each case asserts three things, and the last two are what stop it passing
// vacuously: the credential is absent, the output is non-empty, and it still names
// the base URL - so a "fix" that returns a constant or an empty string fails here.
func TestRendering_NoChannelLeaksTheCredential(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", `{"db.password":{"value":"`+redactionSecret+`","version":1,"type":"text"}}`))
	cfg := Config{BaseURL: srv.URL, APIKey: redactionAPIKey, HTTPClient: srv.Client()}
	client := newHardeningClient(t, srv, func(c *Config) { *c = cfg })

	// Proves the secret really is in the client's cache: without this the "no
	// secret in the output" assertions below could hold for the wrong reason.
	if v, err := client.GetSecret("db.password"); err != nil || v != redactionSecret {
		t.Fatalf("GetSecret = %q, %v - the fixture must hold a real secret", v, err)
	}

	var textBuf, jsonBuf strings.Builder
	// No HTTPClient on this Config: that is the shape under which the JSON handler
	// leaked. With one set, json.Marshal fails on http.Client.CheckRedirect and
	// slog substitutes an error string, so the handler looks clean for a reason
	// that has nothing to do with redaction.
	bare := Config{BaseURL: srv.URL, APIKey: redactionAPIKey}
	slog.New(slog.NewTextHandler(&textBuf, nil)).Info("m", "config", bare, "client", client)
	slog.New(slog.NewJSONHandler(&jsonBuf, nil)).Info("m", "config", bare, "client", client)

	for _, tc := range []struct{ name, out string }{
		{"%v on Config", fmt.Sprintf("%v", cfg)},
		{"%+v on Config", fmt.Sprintf("%+v", cfg)},
		{"%#v on Config", fmt.Sprintf("%#v", cfg)},
		{"%s on Config", sprintfVerb("%s", cfg)},
		{"%q on Config", sprintfVerb("%q", cfg)},
		{"Config in a slice", fmt.Sprintf("%+v", []Config{cfg})},
		{"Config in a map", fmt.Sprintf("%+v", map[string]Config{"k": cfg})},
		{"%v on *Client", fmt.Sprintf("%v", client)},
		{"%+v on *Client", fmt.Sprintf("%+v", client)},
		{"%#v on *Client", fmt.Sprintf("%#v", client)},
		{"print on *Client", fmt.Sprint(client)},
		{"slog TextHandler", textBuf.String()},
		{"slog JSONHandler", jsonBuf.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Contains(tc.out, redactionAPIKey) {
				t.Errorf("the API key reached %s", tc.name)
			}
			if strings.Contains(tc.out, redactionSecret) {
				t.Errorf("a cached secret value reached %s", tc.name)
			}
			if strings.TrimSpace(tc.out) == "" {
				t.Errorf("%s rendered nothing - the assertions above would pass vacuously", tc.name)
			}
			if !strings.Contains(tc.out, srv.URL) {
				t.Errorf("%s no longer names the base URL: %q - redacted must not mean useless", tc.name, tc.out)
			}
		})
	}
}

// sprintfVerb formats through a verb held in a variable.
//
// The verb is not a literal on purpose: a literal would let a linter suggest a
// direct String() call, which defeats the point of exercising fmt's verb dispatch.
func sprintfVerb(verb string, v any) string { return fmt.Sprintf(verb, v) }

// A nil *Client is printable: fmt calls String on a nil pointer receiver, and a
// panic inside a formatting call is a bad trade for a safety feature.
func TestRendering_NilClientDoesNotPanic(t *testing.T) {
	t.Parallel()
	var c *Client
	if got := fmt.Sprintf("%v", c); got != "nexus.Client(nil)" {
		t.Errorf("%%v on a nil client = %q", got)
	}
	if got := fmt.Sprintf("%#v", c); got != "nexus.Client(nil)" {
		t.Errorf("%%#v on a nil client = %q", got)
	}
}

// The rendered form reports whether a credential is configured, and nothing about
// its content - not a prefix, not a length, not a first character.
func TestRendering_ReportsPresenceOnly(t *testing.T) {
	t.Parallel()
	set := Config{BaseURL: "https://svc.westyx.dev", APIKey: redactionAPIKey}.String()
	unset := Config{BaseURL: "https://svc.westyx.dev"}.String()

	if !strings.Contains(set, "APIKey:set") {
		t.Errorf("a configured key should render as set: %q", set)
	}
	if !strings.Contains(unset, "APIKey:unset") {
		t.Errorf("an absent key should render as unset: %q", unset)
	}
	for _, fragment := range []string{redactionAPIKey[:8], "wxs_", fmt.Sprint(len(redactionAPIKey))} {
		if strings.Contains(set, fragment) {
			t.Errorf("the rendered config narrows the key with %q: %q", fragment, set)
		}
	}
}

// The WIF label reports what the consumer wrote. It is not a credential, and a
// reader needs it to tell an unconfigured client from an auto-detecting one.
func TestRendering_WIFLabel(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		wif  *WIFConfig
		want string
	}{
		{"absent", nil, "WIF:off"},
		{"disabled", &WIFConfig{}, "WIF:off"},
		{"auto", &WIFConfig{Enabled: true}, "WIF:auto"},
		{"named", &WIFConfig{Enabled: true, Provider: WIFProviderGCP}, "WIF:gcp"},
	} {
		got := Config{BaseURL: "https://svc.westyx.dev", APIKey: "k", TTL: time.Minute, WIF: tc.wif}.String()
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: want %q in %q", tc.name, tc.want, got)
		}
	}
}

// ── The redirect policy ──────────────────────────────────────────────────────

// A redirect is refused rather than followed. net/http drops only its own
// sensitive headers when a redirect changes domain, so following one would hand
// X-Nexus-API-Key to whatever host the response named - and would then let that
// host's payload become the cache.
func TestRedirect_IsRefusedAndTheKeyNeverTravels(t *testing.T) {
	t.Parallel()
	target := hardeningServer(t, syncBody("", ""))

	var reached atomic.Bool
	var gotKey atomic.Value
	gotKey.Store("")
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/landing" {
			reached.Store(true)
			gotKey.Store(r.Header.Get(headerAPIKey))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(syncBody("", "")))
			return
		}
		http.Redirect(w, r, target.URL+"/landing", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	_, err := NewClient(context.Background(), Config{
		BaseURL:    redirector.URL,
		APIKey:     redactionAPIKey,
		HTTPClient: redirector.Client(),
	})
	if err == nil {
		t.Fatal("NewClient followed a redirect and succeeded; it must refuse one")
	}
	if !strings.Contains(err.Error(), "refusing to follow a redirect") {
		t.Errorf("the error should name the refusal: %v", err)
	}
	if reached.Load() {
		t.Errorf("the redirect target was reached, and it received the key %q", gotKey.Load())
	}
}

// A consumer-supplied client keeps its own redirect policy: the SDK sets the
// policy on a copy, because the value belongs to the application.
func TestRedirect_ConsumerClientIsNotMutated(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", ""))

	consumer := srv.Client()
	newHardeningClient(t, srv, func(c *Config) { c.HTTPClient = consumer })

	if consumer.CheckRedirect != nil {
		t.Error("the SDK set CheckRedirect on the consumer's own http.Client - it must copy it instead")
	}
}

// renderEverywhere renders v through every channel a credential could leak by.
func renderEverywhere(t *testing.T, v any) []string {
	t.Helper()
	out := []string{
		fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v),
		fmt.Sprintf("%s", v), fmt.Sprintf("%q", v), fmt.Sprint(v),
	}
	for _, h := range []func(*bytes.Buffer) slog.Handler{
		func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
		func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
	} {
		var buf bytes.Buffer
		slog.New(h(&buf)).Info("x", "v", v)
		out = append(out, buf.String())
	}
	j, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return append(out, string(j))
}

func TestOIDCToken_NeverPrints(t *testing.T) {
	t.Parallel()
	const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ3b3JrbG9hZCJ9.SIGNATURE-VALUE"
	for _, s := range renderEverywhere(t, OIDCToken{Token: jwt}) {
		if strings.Contains(s, "SIGNATURE-VALUE") || strings.Contains(s, "eyJzdWIi") {
			t.Errorf("an OIDCToken rendering carries the token: %q", s)
		}
	}
}

func TestAWSSignedRequest_NeverPrints(t *testing.T) {
	t.Parallel()
	r := AWSSignedRequest{
		Headers: map[string]string{"Authorization": "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/x, Signature=SIGNATURE-VALUE", "X-Amz-Security-Token": "SESSION-TOKEN-VALUE"},
		Body:    "Action=GetCallerIdentity&Version=2011-06-15",
	}
	for _, s := range renderEverywhere(t, r) {
		if strings.Contains(s, "SIGNATURE-VALUE") || strings.Contains(s, "SESSION-TOKEN-VALUE") || strings.Contains(s, "AKIDEXAMPLE") {
			t.Errorf("an AWSSignedRequest rendering carries a credential: %q", s)
		}
	}
}

func TestConfig_MarshalJSONRedacts(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(Config{APIKey: redactionAPIKey, BaseURL: "https://u:p@svc.westyx.dev/base?q=1#frag", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, leak := range []string{redactionAPIKey, "u:p", "q=1", "frag"} {
		if strings.Contains(s, leak) {
			t.Errorf("json.Marshal(Config) carries %q: %s", leak, s)
		}
	}
	if !strings.Contains(s, "svc.westyx.dev") {
		t.Errorf("json.Marshal(Config) lost the host: %s", s)
	}
}

func TestConfig_StringRedactsEndpoint(t *testing.T) {
	t.Parallel()
	cfg := Config{BaseURL: "https://u:p@svc.westyx.dev/base?q=1#frag", APIKey: redactionAPIKey}
	for _, s := range renderEverywhere(t, cfg) {
		for _, leak := range []string{"u:p", "q=1", "frag", redactionAPIKey} {
			if strings.Contains(s, leak) {
				t.Errorf("a Config rendering carries %q: %q", leak, s)
			}
		}
	}
}

func TestConfig_RedactsProxyURLUserinfo(t *testing.T) {
	t.Parallel()
	cfg := Config{
		BaseURL:  "https://svc.westyx.dev",
		APIKey:   redactionAPIKey,
		ProxyURL: "http://proxyuser:proxypass@127.0.0.1:24790",
	}
	for _, s := range renderEverywhere(t, cfg) {
		for _, leak := range []string{"proxyuser", "proxypass", redactionAPIKey} {
			if strings.Contains(s, leak) {
				t.Errorf("a Config rendering carries %q: %q", leak, s)
			}
		}
	}
}
