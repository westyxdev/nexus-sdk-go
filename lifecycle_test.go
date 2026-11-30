package nexus_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

// nestedConfigPayload returns a /sync body whose configs include a nested
// object and array so the deep-copy contract can be exercised.
func nestedConfigPayload() map[string]any {
	return map[string]any{
		"synced_at": "2026-04-26T14:00:00Z",
		"key_type":  "sk",
		"configs": map[string]any{
			"feature.settings": map[string]any{
				"value": map[string]any{
					"nested": map[string]any{"level": "original"},
					"list":   []any{"a", "b"},
				},
				"source": "service",
			},
			"scalar.config": map[string]any{
				"value":  "unchanged",
				"source": "service",
			},
		},
		"flags": map[string]any{},
	}
}

// newNestedConfigServer serves nestedConfigPayload for testSKKey and counts
// every /v1/sync request so callers can assert whether a background sync ran.
func newNestedConfigServer(t *testing.T, count *atomic.Int64) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Header.Get("X-Nexus-API-Key") != testSKKey {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(nestedConfigPayload())
	})
	// Stream endpoint: block until the request context is cancelled so the SSE
	// goroutine stays connected without emitting events (no extra syncs).
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	})
	return httptest.NewServer(mux)
}

// TestGetConfig_ReturnsDeepCopy verifies that mutating a nested object or array
// obtained from GetConfig cannot reach into the shared cache.
func TestGetConfig_ReturnsDeepCopy(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newNestedConfigServer(t, &count)
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, time.Hour, srv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	v, ok := client.GetConfig("feature.settings")
	if !ok {
		t.Fatal("feature.settings not found")
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any, got %T", v)
	}

	// Mutate the returned nested object and array.
	m["nested"].(map[string]any)["level"] = "mutated"
	m["list"] = append(m["list"].([]any), "c")
	m["injected"] = "should-not-persist"

	// A fresh read must be pristine - the mutation stayed on the caller's copy.
	v2, _ := client.GetConfig("feature.settings")
	m2 := v2.(map[string]any)
	if got := m2["nested"].(map[string]any)["level"]; got != "original" {
		t.Errorf("cache mutated via nested object: level=%q, want %q", got, "original")
	}
	if got := len(m2["list"].([]any)); got != 2 {
		t.Errorf("cache mutated via array: len=%d, want 2", got)
	}
	if _, present := m2["injected"]; present {
		t.Error("cache mutated: injected key leaked into the shared snapshot")
	}
}

// TestGetAllConfigs_ReturnsDeepCopy verifies the same deep-copy contract for the
// bulk accessor.
func TestGetAllConfigs_ReturnsDeepCopy(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newNestedConfigServer(t, &count)
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, time.Hour, srv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	all := client.GetAllConfigs()
	all["feature.settings"].(map[string]any)["nested"].(map[string]any)["level"] = "mutated"

	all2 := client.GetAllConfigs()
	got := all2["feature.settings"].(map[string]any)["nested"].(map[string]any)["level"]
	if got != "original" {
		t.Errorf("GetAllConfigs leaked a mutable reference: level=%q, want %q", got, "original")
	}
}

// TestClosedClient_NoBackgroundSync verifies that once Close has run, reading a
// config past the TTL does not spawn a background sync.
func TestClosedClient_NoBackgroundSync(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newNestedConfigServer(t, &count)
	defer srv.Close()

	// Tiny TTL so the cache is immediately stale after construction.
	client, err := newTestClient(t, testSKKey, time.Millisecond, srv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// One request from the blocking initial sync in NewClient.
	if got := count.Load(); got != 1 {
		t.Fatalf("expected exactly 1 sync from NewClient, got %d", got)
	}

	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Let the TTL elapse, then hammer the read path. A closed client must not
	// trigger any further /v1/sync calls.
	time.Sleep(10 * time.Millisecond)
	for range 20 {
		client.GetConfig("scalar.config")
		client.GetAllConfigs()
	}
	time.Sleep(20 * time.Millisecond) // give any errant goroutine time to fire

	if got := count.Load(); got != 1 {
		t.Errorf("closed client issued background syncs: sync count=%d, want 1", got)
	}
}

// TestConcurrentCloseAndReads stresses the Close-vs-read path: many goroutines
// hammer the (stale) read path while another calls Close. It must not panic
// (WaitGroup misuse) or trip the race detector.
func TestConcurrentCloseAndReads(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	srv := newNestedConfigServer(t, &count)
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, time.Millisecond, srv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	time.Sleep(5 * time.Millisecond) // ensure the cache is stale

	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				client.GetConfig("scalar.config")
				client.GetAllConfigs()
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := client.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	wg.Wait()
}

// TestClose_RemovesFileSecretsAndStaysRemoved verifies that Close removes
// materialised file-secret temp files and that a post-Close read does not
// re-create them.
func TestClose_RemovesFileSecretsAndStaysRemoved(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"synced_at": "2026-04-26T14:00:00Z",
			"key_type":  "sk",
			"configs":   map[string]any{},
			"secrets": map[string]any{
				"tls.cert": map[string]any{
					"value":   "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----",
					"version": 1,
					"type":    "file",
					"source":  "service",
				},
			},
			"flags": map[string]any{},
		})
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := nexus.NewClient(context.Background(), nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		TTL:        time.Millisecond,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	path, ok := client.GetSecretFilePath("tls.cert")
	if !ok {
		t.Fatal("GetSecretFilePath: file secret not materialised")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected temp file to exist before Close: %v", err)
	}

	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("temp file not removed by Close: stat err=%v", err)
	}

	// Reads after Close past the TTL must not re-materialise the secret file.
	time.Sleep(10 * time.Millisecond)
	for range 20 {
		_, _ = client.GetSecret("tls.cert")
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("closed client re-created the orphaned secret file at %q", path)
	}
}
