package nexus

// Contract tests against raw /v1/sync bodies the backend (v0.4.1) produced from its
// own types - see testdata/sync. The bodies are served byte for byte and never
// round-tripped through a parser here, so an integer above 2^53 reaches the SDK
// exactly as the backend wrote it.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func readFixture(t *testing.T, name string) (body []byte, etag string) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "sync", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	tag, err := os.ReadFile(filepath.Join("testdata", "sync", name+".etag"))
	if err != nil {
		t.Fatal(err)
	}
	return body, string(tag)
}

// fixtureServer serves the fixture pick(n) for the n-th /v1/sync, honours
// If-None-Match with a 304, holds the stream open, answers a token exchange with a
// backend session, and counts every request per path.
type fixtureServer struct {
	*httptest.Server
	mu     sync.Mutex
	counts map[string]int
}

func newFixtureServer(t *testing.T, pick func(n int) string) *fixtureServer {
	t.Helper()
	fs := &fixtureServer{counts: map[string]int{}}
	fs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.mu.Lock()
		fs.counts[r.URL.Path]++
		n := fs.counts[r.URL.Path]
		fs.mu.Unlock()
		switch {
		case r.URL.Path == "/v1/sync":
			body, etag := readFixture(t, pick(n))
			if r.Header.Get("If-None-Match") == etag {
				w.Header().Set("ETag", etag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write(body)
		case r.URL.Path == "/v1/stream":
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case r.URL.Path == "/v1/auth/token-exchange":
			_, _ = w.Write([]byte(`{"session_token":"sess","token_type":"Bearer","expires_in":3600,"service_kind":"backend"}`))
		case strings.HasPrefix(r.URL.Path, "/v1/secrets"):
			w.WriteHeader(http.StatusCreated)
		}
	}))
	t.Cleanup(fs.Close)
	return fs
}

func (fs *fixtureServer) count(path string) int {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.counts[path]
}

func fixtureClient(t *testing.T, fs *fixtureServer, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{BaseURL: fs.URL, APIKey: hardeningKey}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := NewClient(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestContract_ConfigValues(t *testing.T) {
	t.Parallel()
	fs := newFixtureServer(t, func(int) string { return "secret_key" })
	c := fixtureClient(t, fs, nil)

	if v, ok := c.GetConfig("big"); !ok || v != json.Number("9007199254740993") {
		t.Fatalf("big = %#v, %v", v, ok)
	}
	if n, err := GetConfigAs[int64](c, "big"); err != nil || n != 9007199254740993 {
		t.Fatalf("GetConfigAs[int64](big) = %d, %v", n, err)
	}
	if _, err := GetConfigAs[int64](c, "too_small"); err == nil {
		t.Fatal("GetConfigAs[int64] accepted -9223372036854775809")
	}
	if v, ok := c.GetConfig("huge_float"); !ok || v != json.Number("1e400") {
		t.Fatalf("huge_float = %#v, %v", v, ok)
	}
	if _, err := GetConfigAs[float64](c, "huge_float"); err == nil {
		t.Fatal("GetConfigAs[float64] accepted 1e400")
	}
}

func TestContract_ConfigShapes(t *testing.T) {
	t.Parallel()
	fs := newFixtureServer(t, func(int) string { return "secret_key" })
	c := fixtureClient(t, fs, nil)
	wantLimits := map[string]any{"max": json.Number("5"), "tiers": []any{"a", "b"}, "nested": map[string]any{"ok": false}}
	if v, _ := c.GetConfig("limits"); !reflect.DeepEqual(v, wantLimits) {
		t.Fatalf("limits = %#v", v)
	}
	wantList := []any{json.Number("9007199254740993"), map[string]any{"id": json.Number("9007199254740993")}}
	if v, _ := c.GetConfig("big_in_list"); !reflect.DeepEqual(v, wantList) {
		t.Fatalf("big_in_list = %#v", v)
	}
	if v, ok := c.GetConfig("nothing"); !ok || v != nil {
		t.Fatalf("nothing = %#v, %v", v, ok)
	}
	if v, ok := c.GetConfig("empty"); !ok || v != "" {
		t.Fatalf("empty = %#v, %v", v, ok)
	}
	if v, ok := c.GetConfig("enabled"); !ok || v != true {
		t.Fatalf("enabled = %#v, %v", v, ok)
	}
}

func TestContract_SecretsFlagsAndKind(t *testing.T) {
	t.Parallel()
	fs := newFixtureServer(t, func(int) string { return "secret_key" })
	c := fixtureClient(t, fs, nil)
	if s, err := c.GetSecret("db.password"); err != nil || s != "s3cr3t-é" {
		t.Fatalf("db.password = %q, %v", s, err)
	}
	if !c.GetFlag("checkout", false) || c.GetFlag("beta", true) {
		t.Fatal("flags do not match the fixture")
	}
	if errs := c.SyncErrors(); len(errs) != 1 || errs[0].Code != "secret_not_set" || errs[0].Key != "api.token" {
		t.Fatalf("SyncErrors = %+v", errs)
	}
	if c.Kind() != ServiceKindBackend || c.KeyType() != "sk" {
		t.Fatalf("Kind = %q, KeyType = %q", c.Kind(), c.KeyType())
	}
}

func TestContract_EmptyCollectionsTolerated(t *testing.T) {
	t.Parallel()
	fs := newFixtureServer(t, func(int) string { return "empty" })
	c := fixtureClient(t, fs, nil)
	if len(c.GetAllConfigs()) != 0 || len(c.GetAllFlags()) != 0 || c.SyncErrors() != nil {
		t.Fatal("an empty sync did not normalise to empty collections")
	}
	if _, err := c.GetSecret("x"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("GetSecret on an empty sync = %v", err)
	}
}

func TestContract_KeyType(t *testing.T) {
	t.Parallel()
	wif := func(cfg *Config) {
		cfg.APIKey = ""
		cfg.WIF = &WIFConfig{Enabled: true, TokenSource: func(context.Context) (string, error) { return "h.p.s", nil }}
	}
	for _, tt := range []struct {
		fixture string
		mutate  func(*Config)
		want    string
	}{
		{"secret_key", nil, "sk"},
		{"wif_backend", wif, "wif"},
		{"wif_frontend", wif, "pk"},
		{"secret_key", func(cfg *Config) { cfg.APIKey = "wxp_" + strings.Repeat("0", 64) }, "pk"},
	} {
		fs := newFixtureServer(t, func(int) string { return tt.fixture })
		c := fixtureClient(t, fs, tt.mutate)
		if got := c.KeyType(); got != tt.want {
			t.Errorf("%s: KeyType = %q, want %q", tt.fixture, got, tt.want)
		}
		if tt.want == "pk" {
			if _, err := c.GetSecret("db.password"); !errors.Is(err, ErrPublicKeyRestricted) {
				t.Errorf("%s: GetSecret = %v, want ErrPublicKeyRestricted", tt.fixture, err)
			}
		}
	}
}

// A static-key client learns the service kind from the sync and refuses every
// secret operation on a frontend service without a request.
func TestContract_ServiceKindFromSync(t *testing.T) {
	t.Parallel()
	fs := newFixtureServer(t, func(int) string { return "public_key" })
	c := fixtureClient(t, fs, nil)
	if c.Kind() != ServiceKindFrontend {
		t.Fatalf("Kind = %q, want frontend", c.Kind())
	}
	ctx := t.Context()
	for name, err := range map[string]error{
		"SetSecret":           c.SetSecret(ctx, "k", "v"),
		"DeleteSecret":        c.DeleteSecret(ctx, "k"),
		"DeleteSecretVersion": c.DeleteSecretVersion(ctx, "k", 1),
	} {
		if !errors.Is(err, ErrPublicKeyRestricted) && !errors.Is(err, ErrServiceKindMismatch) {
			t.Errorf("%s on a frontend service = %v", name, err)
		}
	}
	if n := fs.count("/v1/secrets") + fs.count("/v1/secrets/k"); n != 0 {
		t.Fatalf("%d secret writes were sent for a frontend service", n)
	}
}

// The frontend kind refuses writes even when the key itself is a secret key - the
// case the key-type guard alone does not cover.
func TestWrites_RefusedOnFrontendKindWithSecretKey(t *testing.T) {
	t.Parallel()
	fs := newFixtureServer(t, func(int) string { return "secret_key" })
	c := fixtureClient(t, fs, nil)
	c.mu.Lock()
	c.kind = ServiceKindFrontend
	c.mu.Unlock()
	if err := c.SetSecret(t.Context(), "k", "v"); !errors.Is(err, ErrServiceKindMismatch) {
		t.Fatalf("SetSecret = %v, want ErrServiceKindMismatch", err)
	}
	if err := c.DeleteSecret(t.Context(), "k"); !errors.Is(err, ErrServiceKindMismatch) {
		t.Fatalf("DeleteSecret = %v, want ErrServiceKindMismatch", err)
	}
	if err := c.DeleteSecretVersion(t.Context(), "k", 1); !errors.Is(err, ErrServiceKindMismatch) {
		t.Fatalf("DeleteSecretVersion = %v, want ErrServiceKindMismatch", err)
	}
}

// A consumer that reads only file-type secrets still gets the TTL refresh.
func TestGetSecretFilePath_RefreshesPastTTL(t *testing.T) {
	t.Parallel()
	fs := newFixtureServer(t, func(int) string { return "secret_key" })
	c := fixtureClient(t, fs, func(cfg *Config) { cfg.TTL = time.Millisecond })
	time.Sleep(5 * time.Millisecond)
	if _, ok := c.GetSecretFilePath("tls.key"); !ok {
		t.Fatal("tls.key has no path")
	}
	waitFor(t, func() bool { return fs.count("/v1/sync") >= 2 })
}

// The backend's ETag covers targeting rules as well as values: a rule-only change
// arrives as a 200 with a new tag, the same tag as a 304.
func TestContract_ETagCoversTargeting(t *testing.T) {
	t.Parallel()
	fs := newFixtureServer(t, func(n int) string {
		if n >= 3 {
			return "secret_key_retargeted"
		}
		return "secret_key"
	})
	c := fixtureClient(t, fs, nil)
	rev := c.SnapshotRevision()
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.SnapshotRevision() != rev {
		t.Fatal("a 304 replaced the snapshot")
	}
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.SnapshotRevision() == rev {
		t.Fatal("a new ETag did not replace the snapshot")
	}
}
