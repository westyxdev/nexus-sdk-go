package nexus_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

// ── Mock server helpers ────────────────────────────────────────────────────────

const (
	testSKKey = "wxs_testsecretkey0000000000000000000000000000000000000000000"
	testPKKey = "wxp_testpublickey0000000000000000000000000000000000000000000"
)

// skPayload is the full response returned for a secret-key request.
var skPayload = map[string]any{
	"synced_at": "2026-04-26T14:00:00Z",
	"key_type":  "sk",
	"configs": map[string]any{
		"database.url": map[string]any{
			"value":  "postgres://localhost/nexus",
			"source": "service",
		},
		"app.debug": map[string]any{
			"value":  true,
			"source": "service",
		},
	},
	"secrets": map[string]any{
		"stripe.key": map[string]any{
			"value":   "wxs_stripe_secret",
			"version": 3,
			"source":  "service",
		},
		"inherited.secret": map[string]any{
			"value":   "umbrella_secret_value",
			"version": 1,
			"source":  "umbrella:some-uuid",
		},
	},
	"flags": map[string]any{
		"new.checkout": map[string]any{
			"is_active": true,
			"source":    "service",
		},
		"dark.mode": map[string]any{
			"is_active": false,
			"source":    "umbrella:some-uuid",
		},
	},
}

// pkPayload is the restricted response returned for a public-key request.
var pkPayload = map[string]any{
	"synced_at": "2026-04-26T14:00:00Z",
	"key_type":  "pk",
	"configs": map[string]any{
		"app.debug": map[string]any{
			"value":  true,
			"source": "service",
		},
	},
	// secrets field intentionally omitted - wxp_ keys must not receive secrets.
	"flags": map[string]any{
		"new.checkout": map[string]any{
			"is_active": true,
			"source":    "service",
		},
	},
}

// newMockServer builds an httptest.Server that simulates the Nexus /v1/sync
// endpoint. requestCount is atomically incremented on every request so tests can
// verify caching behaviour.
func newMockServer(t *testing.T, requestCount *atomic.Int64) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)

		apiKey := r.Header.Get("X-Nexus-API-Key")
		if apiKey == "" {
			http.Error(w, `{"error":"missing key"}`, http.StatusUnauthorized)
			return
		}

		// Simulate the ETag / 304 mechanism.
		const mockETag = `"nexus-etag-v1"`
		if r.Header.Get("If-None-Match") == mockETag {
			w.WriteHeader(http.StatusNotModified)
			return
		}

		switch apiKey {
		case testSKKey:
			w.Header().Set("ETag", mockETag)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(skPayload)
		case testPKKey:
			w.Header().Set("ETag", mockETag)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(pkPayload)
		case "invalid_key":
			http.Error(w, `{"error":"invalid credentials or endpoint"}`, http.StatusUnauthorized)
		case "not_found_key":
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		default:
			http.Error(w, `{"error":"unknown"}`, http.StatusUnauthorized)
		}
	})
	// A healthy backend holds the stream open; a 404 here would be read as an
	// unknown service and hold the background refresh.
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})

	// Closed by t.Cleanup, never by the caller's defer: Close waits for the open
	// stream request, which ends only when the client - registered later, so
	// closed earlier - lets go of it.
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// newTestClient creates a Client pointed at the mock server with a custom TTL and
// closes it when the test ends.
//
// The cleanup is not optional. A client keeps its SSE connection open for its own
// lifetime - deliberately, since it must outlive any request-scoped context - so a
// client left open holds a connection to the httptest server, and
// httptest.Server.Close blocks until every outstanding request finishes. A leaked
// client therefore hangs the test binary rather than merely wasting a goroutine.
func newTestClient(t *testing.T, apiKey string, ttl time.Duration, srv *httptest.Server) (*nexus.Client, error) {
	t.Helper()
	client, err := nexus.NewClient(context.Background(), nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     apiKey,
		TTL:        ttl,
		HTTPClient: srv.Client(),
	})
	if client != nil {
		t.Cleanup(func() { _ = client.Close() })
	}
	return client, err
}

// ── Tests ─────────────────────────────────────────────────────────────────────

func TestNewClient_SKKey_Success(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if client.KeyType() != "sk" {
		t.Errorf("expected key_type=sk, got %s", client.KeyType())
	}
	if count.Load() != 1 {
		t.Errorf("expected exactly 1 sync request on init, got %d", count.Load())
	}
}

func TestNewClient_PKKey_Success(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, err := newTestClient(t, testPKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if client.KeyType() != "pk" {
		t.Errorf("expected key_type=pk, got %s", client.KeyType())
	}
}

func TestNewClient_InvalidKey_Returns401(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	_, err := newTestClient(t, "invalid_key", 60*time.Second, srv)
	if err == nil {
		t.Fatal("expected error for invalid key, got nil")
	}
}

func TestNewClient_NotFound_Returns404(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	_, err := newTestClient(t, "not_found_key", 60*time.Second, srv)
	if err == nil {
		t.Fatal("expected error for not-found endpoint, got nil")
	}
}

// The endpoint comes from Config.BaseURL, else from ServiceEndpointEnv, which
// `westyx dev run` sets; these tests set the process environment, so none is parallel.
func TestNewClient_BaseURLFromTheEnvironment(t *testing.T) {
	var count atomic.Int64
	srv := newMockServer(t, &count)
	t.Setenv(nexus.ServiceEndpointEnv, "  "+srv.URL+"/  ")

	client, err := nexus.NewClient(context.Background(), nexus.Config{APIKey: testSKKey, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("a trimmed loopback endpoint from the environment must work: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if count.Load() == 0 {
		t.Error("the client never reached the endpoint from the environment")
	}
}

func TestNewClient_BaseURLWinsOverTheEnvironment(t *testing.T) {
	var count atomic.Int64
	srv := newMockServer(t, &count)
	t.Setenv(nexus.ServiceEndpointEnv, "https://elsewhere.invalid")

	client, err := newTestClient(t, testSKKey, time.Minute, srv)
	if err != nil {
		t.Fatalf("the field must win over the variable: %v", err)
	}
	if client == nil || count.Load() == 0 {
		t.Error("the client did not reach the endpoint named in the config")
	}
}

func TestNewClient_EndpointErrorsNameTheirSource(t *testing.T) {
	tests := []struct {
		name, field, env string
		want             []string
	}{
		{name: "neither set", want: []string{"BaseURL is required", nexus.ServiceEndpointEnv}},
		{name: "whitespace variable is unset", env: "   ", want: []string{"BaseURL is required"}},
		{name: "variable without a host", env: "svc", want: []string{`invalid WESTYX_SERVICE_ENDPOINT "svc": no host`}},
		{name: "unparsable variable", env: "https://[bad", want: []string{"invalid WESTYX_SERVICE_ENDPOINT"}},
		{name: "plain http variable", env: "http://svc.westyx.dev", want: []string{"WESTYX_SERVICE_ENDPOINT must use https"}},
		{name: "plain http field", field: "http://svc.westyx.dev", want: []string{"BaseURL must use https"}},
		{name: "field without a host", field: "svc", want: []string{`invalid BaseURL "svc": no host`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(nexus.ServiceEndpointEnv, tt.env)
			_, err := nexus.NewClient(context.Background(), nexus.Config{BaseURL: tt.field, APIKey: testSKKey})
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "%!") {
				t.Errorf("malformed error: %q", err)
			}
		})
	}
}

func TestNewClient_EmptyAPIKey_ReturnsError(t *testing.T) {
	t.Parallel()
	_, err := nexus.NewClient(context.Background(), nexus.Config{
		BaseURL: "http://localhost",
	})
	if err == nil {
		t.Fatal("expected error for empty APIKey")
	}
}

// ── GetConfig ─────────────────────────────────────────────────────────────────

func TestGetConfig_ExistingKey_SKKey(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatal(err)
	}

	val, ok := client.GetConfig("database.url")
	if !ok {
		t.Fatal("expected GetConfig to return ok=true for existing key")
	}
	if val != "postgres://localhost/nexus" {
		t.Errorf("unexpected value: %v", val)
	}
}

func TestGetConfig_MissingKey_ReturnsFalse(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	_, ok := client.GetConfig("does.not.exist")
	if ok {
		t.Error("expected ok=false for missing key")
	}
}

func TestGetConfig_PKKey_OnlyPublicConfigs(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testPKKey, 60*time.Second, srv)

	// public config must be present
	_, ok := client.GetConfig("app.debug")
	if !ok {
		t.Error("expected public config to be available with wxp_ key")
	}

	// private config must NOT be present (not included in pk_ payload)
	_, ok = client.GetConfig("database.url")
	if ok {
		t.Error("expected private config to be absent with wxp_ key")
	}
}

// ── GetSecret ─────────────────────────────────────────────────────────────────

func TestGetSecret_SKKey_ExistingKey(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	val, err := client.GetSecret("stripe.key")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "wxs_stripe_secret" {
		t.Errorf("unexpected secret value: %s", val)
	}
}

func TestGetSecret_SKKey_InheritedFromUmbrella(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	val, err := client.GetSecret("inherited.secret")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "umbrella_secret_value" {
		t.Errorf("unexpected secret value: %s", val)
	}
}

func TestGetSecret_SKKey_MissingKey_ReturnsError(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	_, err := client.GetSecret("does.not.exist")
	if err == nil {
		t.Fatal("expected ErrSecretNotFound, got nil")
	}
}

func TestGetSecret_PKKey_ReturnsPublicKeyRestricted(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testPKKey, 60*time.Second, srv)

	_, err := client.GetSecret("stripe.key")
	if !errors.Is(err, nexus.ErrPublicKeyRestricted) {
		t.Errorf("expected ErrPublicKeyRestricted, got %v", err)
	}
}

// ── GetFlag ───────────────────────────────────────────────────────────────────

func TestGetFlag_ActiveFlag(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	if !client.GetFlag("new.checkout", false) {
		t.Error("expected new.checkout flag to be active")
	}
}

func TestGetFlag_InactiveFlag(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	if client.GetFlag("dark.mode", true) {
		t.Error("expected dark.mode flag to be inactive")
	}
}

func TestGetFlag_MissingKey_ReturnsDefault(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	// defaultValue=true for missing key
	if !client.GetFlag("non.existent", true) {
		t.Error("expected defaultValue=true for missing flag")
	}
	// defaultValue=false for missing key
	if client.GetFlag("non.existent", false) {
		t.Error("expected defaultValue=false for missing flag")
	}
}

// ── FindFlag ──────────────────────────────────────────────────────────────────

// FindFlag has to separate the three states GetFlag collapses into two. Asserting
// only that GetFlag returns the default for a missing key cannot distinguish
// "absent" from "present and off", which is the whole reason FindFlag exists.
func TestFindFlag_SeparatesAbsentFromPresentAndOff(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	tests := []struct {
		name      string
		key       string
		wantValue bool
		wantOK    bool
	}{
		{name: "present and active", key: "new.checkout", wantValue: true, wantOK: true},
		{name: "present and inactive", key: "dark.mode", wantValue: false, wantOK: true},
		{name: "absent", key: "non.existent", wantValue: false, wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			value, ok := client.FindFlag(tc.key)
			if ok != tc.wantOK {
				t.Errorf("ok: got %v, want %v", ok, tc.wantOK)
			}
			if value != tc.wantValue {
				t.Errorf("value: got %v, want %v", value, tc.wantValue)
			}
		})
	}
}

// GetFlag is expressed in terms of FindFlag so the two cannot drift; this pins
// that the default is applied only for an absent key, never for a present one.
func TestGetFlag_AgreesWithFindFlag(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	for _, key := range []string{"new.checkout", "dark.mode", "non.existent"} {
		value, ok := client.FindFlag(key)
		for _, def := range []bool{true, false} {
			want := def
			if ok {
				want = value
			}
			if got := client.GetFlag(key, def); got != want {
				t.Errorf("GetFlag(%q, %v) = %v, want %v", key, def, got, want)
			}
		}
	}
}

func TestGetFlag_PKKey_FlagsPresent(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testPKKey, 60*time.Second, srv)

	if !client.GetFlag("new.checkout", false) {
		t.Error("expected flag to be available with wxp_ key")
	}
}

// ── Cache behaviour ───────────────────────────────────────────────────────────

func TestCache_HitWithinTTL_NoExtraRequest(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)
	before := count.Load() // should be 1 from NewClient

	// Multiple reads must not trigger additional syncs within TTL.
	for range 10 {
		client.GetConfig("database.url")
		client.GetSecret("stripe.key") //nolint:errcheck
		client.GetFlag("new.checkout", false)
	}

	if count.Load() != before {
		t.Errorf("expected no additional sync requests within TTL, got %d total", count.Load())
	}
}

func TestCache_Expiry_TriggersBackgroundSync(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	// Very short TTL so the cache expires almost immediately.
	client, _ := newTestClient(t, testSKKey, 50*time.Millisecond, srv)
	if count.Load() != 1 {
		t.Fatalf("expected 1 sync on init, got %d", count.Load())
	}

	// Wait for TTL to expire.
	time.Sleep(100 * time.Millisecond)

	// Trigger the expiry check - stale data is returned, background sync fires.
	client.GetConfig("database.url")

	// Give the background goroutine time to complete.
	time.Sleep(100 * time.Millisecond)

	if count.Load() < 2 {
		t.Errorf("expected at least 2 sync requests after TTL expiry, got %d", count.Load())
	}
}

func TestCache_Expiry_StaleDataServedDuringRefresh(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 50*time.Millisecond, srv)

	// Wait for expiry.
	time.Sleep(100 * time.Millisecond)

	// GetConfig must still return a value (stale cache) even if a sync is in flight.
	val, ok := client.GetConfig("database.url")
	if !ok || val == nil {
		t.Error("expected stale cache to be served during background refresh")
	}
}

// ── ETag / 304 ────────────────────────────────────────────────────────────────

func TestSync_ETag_304_RetainedCache(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	// Short TTL to force a second sync quickly.
	client, _ := newTestClient(t, testSKKey, 50*time.Millisecond, srv)
	time.Sleep(100 * time.Millisecond)

	// Explicit second sync - the mock server will return 304 because our ETag matches.
	before := count.Load()
	err := client.Sync(context.Background())
	if err != nil {
		t.Fatalf("Sync returned error on 304: %v", err)
	}
	_ = before

	// Cache must still serve data after a 304.
	_, ok := client.GetConfig("database.url")
	if !ok {
		t.Error("cache must remain valid after 304 Not Modified")
	}
}

// ── Background sync failure - serves stale data ───────────────────────────────

func TestBackgroundSync_Failure_ServesStaleData(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newMockServer(t, &count)

	client, _ := newTestClient(t, testSKKey, 50*time.Millisecond, srv)

	// Close the server to force background sync failure.
	srv.Close()
	time.Sleep(100 * time.Millisecond)

	// Trigger expiry check - background goroutine will fail silently.
	val, ok := client.GetConfig("database.url")
	if !ok || val == nil {
		t.Error("expected stale data to be served after background sync failure")
	}
}

// ── Write API ─────────────────────────────────────────────────────────────────

// newWriteMockServer creates a mock server that handles both /v1/sync (initial
// sync) and the write endpoints (POST/DELETE /v1/secrets).
func newWriteMockServer(t *testing.T, keyType string, writeHandler http.HandlerFunc) *httptest.Server {
	t.Helper()

	syncPayload := map[string]any{
		"synced_at": "2024-01-01T00:00:00Z",
		"key_type":  keyType,
		"configs":   map[string]any{},
		"secrets":   map[string]any{},
		"flags":     map[string]any{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(syncPayload)
	})
	mux.HandleFunc("/v1/secrets", writeHandler)
	// Route DELETE /v1/secrets/<key> - the mux matches the prefix.
	mux.HandleFunc("/v1/secrets/", writeHandler)

	return httptest.NewServer(mux)
}

func TestClient_SetSecret_SKKey_Success(t *testing.T) {
	t.Parallel()
	srv := newWriteMockServer(t, "sk", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusCreated)
	})
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	if err := client.SetSecret(context.Background(), "db.pass", "s3cr3t"); err != nil {
		t.Errorf("SetSecret returned unexpected error: %v", err)
	}
}

func TestClient_SetSecret_PKKey_ReturnsError(t *testing.T) {
	t.Parallel()
	srv := newWriteMockServer(t, "pk", func(w http.ResponseWriter, r *http.Request) {
		// Should never be reached - PK check is client-side.
		w.WriteHeader(http.StatusCreated)
	})
	defer srv.Close()

	client, err := newTestClient(t, testPKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	err = client.SetSecret(context.Background(), "db.pass", "s3cr3t")
	if !errors.Is(err, nexus.ErrPublicKeyRestricted) {
		t.Errorf("expected ErrPublicKeyRestricted, got %v", err)
	}
}

func TestClient_DeleteSecret_Success(t *testing.T) {
	t.Parallel()
	srv := newWriteMockServer(t, "sk", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	if err := client.DeleteSecret(context.Background(), "db.pass"); err != nil {
		t.Errorf("DeleteSecret returned unexpected error: %v", err)
	}
}

func TestClient_DeleteSecretVersion_SKKey_Success(t *testing.T) {
	t.Parallel()
	srv := newWriteMockServer(t, "sk", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.URL.Path == "/v1/secrets/db.pass" && r.URL.Query().Get("version") == "2" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"message":"secret version deleted","key":"db.pass","version":"2"}`))
			return
		}
		http.Error(w, "unexpected request", http.StatusBadRequest)
	})
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	if err := client.DeleteSecretVersion(context.Background(), "db.pass", 2); err != nil {
		t.Errorf("DeleteSecretVersion returned unexpected error: %v", err)
	}
}

func TestClient_DeleteSecretVersion_PKKey_ReturnsError(t *testing.T) {
	t.Parallel()
	srv := newWriteMockServer(t, "pk", func(w http.ResponseWriter, r *http.Request) {
		// Should never be reached - PK check is client-side.
		w.WriteHeader(http.StatusOK)
	})
	defer srv.Close()

	client, err := newTestClient(t, testPKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	err = client.DeleteSecretVersion(context.Background(), "db.pass", 2)
	if !errors.Is(err, nexus.ErrPublicKeyRestricted) {
		t.Errorf("expected ErrPublicKeyRestricted, got %v", err)
	}
}

func TestClient_SetSecret_ErrorStatuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		statusCode int
		wantErr    error
	}{
		{"unauthorized", http.StatusUnauthorized, nexus.ErrUnauthorized},
		{"billing", http.StatusPaymentRequired, nexus.ErrBilling},
		{"rate limited", http.StatusTooManyRequests, nexus.ErrRateLimited},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWriteMockServer(t, "sk", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == "/v1/secrets" {
					w.WriteHeader(tc.statusCode)
					return
				}
			})
			defer srv.Close()
			c, err := nexus.NewClient(t.Context(), nexus.Config{BaseURL: srv.URL, APIKey: testSKKey})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.SetSecret(t.Context(), "k", "v")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("want %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestClient_DeleteSecret_ErrorStatuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		statusCode int
		wantErr    error
	}{
		{"not found", http.StatusNotFound, nexus.ErrNotFound},
		{"unauthorized", http.StatusUnauthorized, nexus.ErrUnauthorized},
		{"billing", http.StatusPaymentRequired, nexus.ErrBilling},
		{"rate limited", http.StatusTooManyRequests, nexus.ErrRateLimited},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWriteMockServer(t, "sk", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					w.WriteHeader(tc.statusCode)
					return
				}
			})
			defer srv.Close()
			c, err := nexus.NewClient(t.Context(), nexus.Config{BaseURL: srv.URL, APIKey: testSKKey})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.DeleteSecret(t.Context(), "k")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("want %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestClient_DeleteSecretVersion_ErrorStatuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		statusCode int
		wantErr    error
	}{
		{"not found", http.StatusNotFound, nexus.ErrNotFound},
		{"unauthorized", http.StatusUnauthorized, nexus.ErrUnauthorized},
		{"billing", http.StatusPaymentRequired, nexus.ErrBilling},
		{"rate limited", http.StatusTooManyRequests, nexus.ErrRateLimited},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWriteMockServer(t, "sk", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					w.WriteHeader(tc.statusCode)
					return
				}
			})
			defer srv.Close()
			c, err := nexus.NewClient(t.Context(), nexus.Config{BaseURL: srv.URL, APIKey: testSKKey})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.DeleteSecretVersion(t.Context(), "k", 2)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("want %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestClient_WriteMethods_UnexpectedStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		call func(context.Context, *nexus.Client) error
	}{
		{"SetSecret", func(ctx context.Context, c *nexus.Client) error { return c.SetSecret(ctx, "k", "v") }},
		{"DeleteSecret", func(ctx context.Context, c *nexus.Client) error { return c.DeleteSecret(ctx, "k") }},
		{"DeleteSecretVersion", func(ctx context.Context, c *nexus.Client) error {
			return c.DeleteSecretVersion(ctx, "k", 2)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWriteMockServer(t, "sk", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost || r.Method == http.MethodDelete {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
			})
			defer srv.Close()
			c, err := nexus.NewClient(t.Context(), nexus.Config{BaseURL: srv.URL, APIKey: testSKKey})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = tc.call(t.Context(), c)
			if err == nil || !strings.Contains(err.Error(), "unexpected status") {
				t.Fatalf("want an unexpected-status error, got %v", err)
			}
		})
	}
}

// ── Sync omissions and serialised syncs ───────────────────────────────────────

const omissionOne = `{"code":"secret_not_set","resource_type":"secret","key":"DB_PASSWORD","detail":"no value yet"}`
const omissionTwo = `{"code":"config_unresolved_secret","resource_type":"config","key":"DATABASE_URL","secret":"DB_PASSWORD","detail":"not delivered"}`

// sequenceServer answers each /v1/sync with the next body; a "" body is a 304.
func sequenceServer(t *testing.T, delays []time.Duration, bodies ...string) *httptest.Server {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sync" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		i := int(n.Add(1)) - 1
		if i >= len(bodies) {
			i = len(bodies) - 1
		}
		if i < len(delays) {
			time.Sleep(delays[i])
		}
		if bodies[i] == "" {
			w.Header().Set("ETag", `"v"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(bodies[i]))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func syncWithErrors(errs ...string) string {
	return `{"synced_at":"2026-11-11T08:00:00Z","key_type":"sk","errors":[` + strings.Join(errs, ",") + `]}`
}

func TestSyncErrors_ExposedAndWarnedOncePerOmission(t *testing.T) {
	t.Parallel()
	srv := sequenceServer(t, nil, syncWithErrors(omissionOne), syncWithErrors(omissionOne, omissionTwo), "", syncWithErrors())
	var logs bytes.Buffer
	var mu sync.Mutex
	client, err := nexus.NewClient(context.Background(), nexus.Config{
		BaseURL: srv.URL, APIKey: "wxs_test", HTTPClient: srv.Client(),
		Logger: slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	warnings := func() int {
		mu.Lock()
		defer mu.Unlock()
		return strings.Count(logs.String(), `msg="sync left out a resource"`)
	}

	if got := client.SyncErrors(); len(got) != 1 || got[0] != (nexus.SyncError{Code: "secret_not_set", ResourceType: "secret", Key: "DB_PASSWORD", Detail: "no value yet"}) {
		t.Fatalf("SyncErrors = %#v", got)
	}
	if warnings() != 1 {
		t.Fatalf("warnings = %d", warnings())
	}

	if err := client.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := client.SyncErrors(); len(got) != 2 || got[1].Secret != "DB_PASSWORD" || warnings() != 2 {
		t.Fatalf("SyncErrors = %#v, warnings = %d", got, warnings())
	}

	if err := client.Sync(context.Background()); err != nil { // 304
		t.Fatal(err)
	}
	if len(client.SyncErrors()) != 2 {
		t.Fatal("a 304 must keep the list")
	}

	if err := client.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(client.SyncErrors()) != 0 || warnings() != 2 {
		t.Fatalf("SyncErrors = %#v, warnings = %d", client.SyncErrors(), warnings())
	}
}

func TestSyncErrors_DisableSyncErrorLogKeepsTheList(t *testing.T) {
	t.Parallel()
	srv := sequenceServer(t, nil, syncWithErrors(omissionOne))
	var logs bytes.Buffer
	client, err := nexus.NewClient(context.Background(), nexus.Config{
		BaseURL: srv.URL, APIKey: "wxs_test", HTTPClient: srv.Client(),
		Logger: slog.New(slog.NewTextHandler(&logs, nil)), DisableSyncErrorLog: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	if len(client.SyncErrors()) != 1 || strings.Contains(logs.String(), "sync left out a resource") {
		t.Fatalf("SyncErrors = %#v, logs = %s", client.SyncErrors(), logs.String())
	}
}

func TestSync_ASlowOlderResponseDoesNotOverwriteANewerOne(t *testing.T) {
	t.Parallel()
	body := func(v string) string {
		return `{"synced_at":"2026-11-11T08:00:00Z","key_type":"sk","configs":{"greeting":{"value":"` + v + `","source":"service"}}}`
	}
	srv := sequenceServer(t, []time.Duration{0, 400 * time.Millisecond, 0}, body("initial"), body("old"), body("new"))
	client, err := newTestClient(t, "wxs_test", time.Minute, srv)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = client.Sync(context.Background()) }()
	time.Sleep(100 * time.Millisecond)
	go func() { defer wg.Done(); _ = client.Sync(context.Background()) }()
	wg.Wait()

	if v, _ := client.GetConfig("greeting"); v != "new" {
		t.Fatalf("greeting = %v, want new", v)
	}
}

func TestSync_AWaitingCallerHonoursItsContext(t *testing.T) {
	t.Parallel()
	body := `{"synced_at":"2026-11-11T08:00:00Z","key_type":"sk"}`
	srv := sequenceServer(t, []time.Duration{0, 500 * time.Millisecond, 0}, body, body, body)
	client, err := newTestClient(t, "wxs_test", time.Minute, srv)
	if err != nil {
		t.Fatal(err)
	}

	go func() { _ = client.Sync(context.Background()) }()
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := client.Sync(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a caller waiting for the slot must return on its context, got %v", err)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
