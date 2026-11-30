package nexus

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
)

// Every request the SDK sends to Nexus names the SDK and its version, so the
// service can tell which SDK and release a caller runs.
func TestEveryNexusRequestCarriesSDKHeader(t *testing.T) {
	t.Parallel()
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(Version) {
		t.Fatalf("Version = %q, want a plain semver", Version)
	}
	want := "go/" + Version

	var mu sync.Mutex
	seen := map[string]string{}
	record := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		key := r.Method + " " + r.URL.Path
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		seen[key] = r.Header.Get("X-Nexus-SDK")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/token-exchange", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_, _ = w.Write([]byte(`{"session_token":"sess","token_type":"Bearer","expires_in":3600,"service_kind":"backend"}`))
	})
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_, _ = w.Write([]byte(syncBody("", "")))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	mux.HandleFunc("/v1/flags/evaluate-ab", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_, _ = w.Write([]byte(`{"results":{}}`))
	})
	mux.HandleFunc("/v1/secrets", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.WriteHeader(http.StatusCreated)
	})
	mux.HandleFunc("/v1/secrets/k", func(w http.ResponseWriter, r *http.Request) {
		record(r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	c, err := NewClient(t.Context(), Config{
		BaseURL: srv.URL,
		WIF: &WIFConfig{Enabled: true, TokenSource: func(context.Context) (string, error) {
			return "header.payload.signature", nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx := t.Context()
	if _, err := c.EvaluateAB(ctx, []string{"f"}, "u", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.SetSecret(ctx, "k", "v"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSecret(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSecretVersion(ctx, "k", 1); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		_, ok := seen["GET /v1/stream"]
		return ok
	})

	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{
		"POST /v1/auth/token-exchange", "GET /v1/sync", "GET /v1/stream", "POST /v1/flags/evaluate-ab",
		"POST /v1/secrets", "DELETE /v1/secrets/k", "DELETE /v1/secrets/k?version=1",
	} {
		got, ok := seen[path]
		if !ok {
			t.Errorf("%s was never requested", path)
			continue
		}
		if got != want {
			t.Errorf("%s carried X-Nexus-SDK %q, want %q", path, got, want)
		}
	}
}

// Metadata services are not Nexus: they get nothing that identifies the SDK.
func TestMetadataRequestsCarryNoSDKHeader(t *testing.T) {
	t.Parallel()
	var got string
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		got = r.Header.Get("X-Nexus-SDK")
		_, _ = w.Write([]byte("header.payload.signature"))
	}))
	t.Cleanup(srv.Close)
	if _, err := gcpTokenSourceAt(newMetadataClient(), srv.URL, "aud")(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !hit || got != "" {
		t.Fatalf("metadata request hit=%v carried X-Nexus-SDK %q", hit, got)
	}
}
