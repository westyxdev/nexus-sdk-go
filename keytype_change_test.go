package nexus

// Regression tests for the effective key type and for the change notification.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// syncBodyKeyType is syncBody with the key_type the server reports made explicit.
func syncBodyKeyType(keyType, secrets string) string {
	if secrets == "" {
		secrets = "{}"
	}
	return fmt.Sprintf(`{"synced_at":"2026-01-01T00:00:00Z","key_type":%q,"service_kind":"backend","configs":{},"secrets":%s,"flags":{}}`,
		keyType, secrets)
}

// The guard must honour the classification the backend sent, not only the key's
// prefix. A key is public if either signal says so: the guard refuses, so either
// is sufficient on its own and neither has to be trusted alone.
func TestKeyType_ServerClassificationIsHonoured(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		apiKey     string
		serverType string
		wantPublic bool
	}{
		{"wxp_ prefix, server agrees", "wxp_abc", "pk", true},
		{"wxp_ prefix, server says sk", "wxp_abc", "sk", true},
		{"legacy public key, server says pk", "pk_live_abc", "pk", true},
		{"unprefixed key, server says pk", "not-a-key", "pk", true},
		{"wxs_ key, server says sk", "wxs_abc", "sk", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := hardeningServer(t, syncBodyKeyType(tc.serverType,
				`{"db.password":{"value":"`+redactionSecret+`","version":1,"type":"text"}}`))
			client := newHardeningClient(t, srv, func(c *Config) { c.APIKey = tc.apiKey })

			_, err := client.GetSecret("db.password")
			refused := errors.Is(err, ErrPublicKeyRestricted)

			if refused != tc.wantPublic {
				t.Errorf("GetSecret refused = %v, want %v (err: %v)", refused, tc.wantPublic, err)
			}
			want := keyTypeSK
			if tc.wantPublic {
				want = keyTypePK
			}
			if got := client.KeyType(); got != want {
				t.Errorf("KeyType() = %q, want %q - the exported accessor must report the effective type", got, want)
			}
			if _, ok := client.GetSecretFilePath("db.password"); ok == tc.wantPublic && tc.wantPublic {
				t.Error("GetSecretFilePath answered for a public key")
			}
		})
	}
}

// A write method is refused on the same basis as a read.
func TestKeyType_WritesRefusedOnAServerReportedPublicKey(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBodyKeyType("pk", ""))
	client := newHardeningClient(t, srv, func(c *Config) { c.APIKey = "pk_live_abc" })

	for name, err := range map[string]error{
		"SetSecret":           client.SetSecret(context.Background(), "k", "v"),
		"DeleteSecret":        client.DeleteSecret(context.Background(), "k"),
		"DeleteSecretVersion": client.DeleteSecretVersion(context.Background(), "k", 1),
	} {
		if !errors.Is(err, ErrPublicKeyRestricted) {
			t.Errorf("%s: err = %v, want ErrPublicKeyRestricted", name, err)
		}
	}
}

// ── The change notification ──────────────────────────────────────────────────

// A sync that replaces the cache bumps the revision and calls every subscriber,
// and the callback sees the new values - which is what distinguishes it from
// StreamObserver.OnEvent, which fires before the sync it announces.
func TestSubscribe_FiresAfterTheSnapshotIsVisible(t *testing.T) {
	t.Parallel()
	var flagValue atomic.Bool
	flagValue.Store(true)
	var etag atomic.Int64
	etag.Store(1)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(headerETag, fmt.Sprintf("%d", etag.Load()))
		_, _ = fmt.Fprintf(w, `{"synced_at":"2026-01-01T00:00:00Z","key_type":"sk","service_kind":"backend","configs":{},"secrets":{},"flags":{"banner":{"is_active":%v}}}`,
			flagValue.Load())
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newHardeningClient(t, srv, func(c *Config) { c.HTTPClient = srv.Client() })

	first := client.SnapshotRevision()
	if first == 0 {
		t.Fatal("the initial sync should have bumped the revision")
	}

	seen := make(chan bool, 4)
	cancel := client.Subscribe(func() { seen <- client.GetFlag("banner", false) })

	// A second sync with the same etag is a 200 with new contents.
	flagValue.Store(false)
	etag.Add(1)
	if err := client.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-seen:
		if got {
			t.Error("the subscriber ran before the new snapshot was visible: it read the old value")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the subscriber was not called")
	}
	if client.SnapshotRevision() <= first {
		t.Error("the revision did not advance on a sync that replaced the contents")
	}

	// Cancelling stops it, and cancelling twice is harmless.
	cancel()
	cancel()
	etag.Add(1)
	if err := client.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-seen:
		t.Error("a cancelled subscriber was still called")
	case <-time.After(200 * time.Millisecond):
	}
}

// A 304 leaves the contents alone, so it must leave the revision alone too: that
// is what makes the revision usable as "did the configuration change".
func TestSubscribe_NotModifiedDoesNotNotify(t *testing.T) {
	t.Parallel()
	var syncs atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		if syncs.Add(1) > 1 && r.Header.Get(headerIfNoMatch) != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(headerETag, "constant")
		_, _ = w.Write([]byte(syncBody("", "")))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newHardeningClient(t, srv, func(c *Config) { c.HTTPClient = srv.Client() })

	var calls atomic.Int64
	client.Subscribe(func() { calls.Add(1) })
	before := client.SnapshotRevision()

	if err := client.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 0 {
		t.Errorf("a 304 called the subscriber %d times", got)
	}
	if client.SnapshotRevision() != before {
		t.Error("a 304 advanced the revision")
	}
}

// A panicking subscriber is contained: these run on the SDK's own goroutine, where
// an unrecovered panic would end the host process.
func TestSubscribe_PanicIsContained(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", ""))
	client := newHardeningClient(t, srv, func(c *Config) { c.HTTPClient = srv.Client() })

	client.Subscribe(func() { panic("consumer callback") })
	var ran atomic.Bool
	client.Subscribe(func() { ran.Store(true) })

	if err := client.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !ran.Load() {
		t.Error("a panicking subscriber stopped the others from running")
	}
}

// A nil callback is accepted and does nothing, so a caller does not have to guard.
func TestSubscribe_NilIsANoop(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", ""))
	client := newHardeningClient(t, srv, func(c *Config) { c.HTTPClient = srv.Client() })
	client.Subscribe(nil)()
}
