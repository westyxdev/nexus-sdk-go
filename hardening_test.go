package nexus

// Regression tests: each one fails if the defect it covers comes back. Where a
// defect had a shape that could reappear elsewhere, the test checks the shape
// rather than the single instance.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const hardeningKey = "wxs_testkey000000000000000000000000000000000000000000000000000"

// syncBody returns a /v1/sync response body with the given inline JSON fragments.
func syncBody(configs, secrets string) string {
	if configs == "" {
		configs = "{}"
	}
	if secrets == "" {
		secrets = "{}"
	}
	return fmt.Sprintf(`{"synced_at":"2026-01-01T00:00:00Z","key_type":"sk","service_kind":"backend","configs":%s,"secrets":%s,"flags":{}}`, configs, secrets)
}

// hardeningServer serves /v1/sync with the given body and holds /v1/stream open
// until the request context ends, which is what a healthy backend does.
//
// Shutdown is registered with t.Cleanup rather than left to the caller's defer,
// and that ordering is load-bearing: httptest.Server.Close blocks until every
// outstanding request has finished, the SDK holds its SSE request open for the
// client's whole life, and cleanups run after defers. A `defer srv.Close()` in the
// test body would therefore run before the client was closed and deadlock. Both
// this and newHardeningClient use t.Cleanup, which is LIFO - so the client, being
// registered second, is always closed first.
func hardeningServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		// The flush matters: net/http buffers the response, so without it the
		// headers do not reach the client until the handler returns, and the SDK
		// would sit waiting for a response header on a connection the server
		// considers established.
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newHardeningClient(t *testing.T, srv *httptest.Server, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		BaseURL:    srv.URL,
		APIKey:     hardeningKey,
		HTTPClient: srv.Client(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	client, err := NewClient(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// ── File-type secrets on disk ────────────────────────────────────────────────

func TestFileSecret_CreatedOwnerOnly(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", `{"tls.key":{"value":"PEM DATA","version":1,"type":"file"}}`))

	client := newHardeningClient(t, srv, nil)

	path, ok := client.GetSecretFilePath("tls.key")
	if !ok {
		t.Fatal("expected a materialised path")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("file mode = %04o, want 0600 - a materialised secret must not be readable by other local users", perm)
	}

	// The directory is the client's own, created 0700 by os.MkdirTemp - stat it
	// rather than trust the primitive, because the equivalent primitive in
	// another language applied a default mode unless told otherwise.
	dir := filepath.Dir(path)
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !dirInfo.IsDir() {
		t.Fatalf("%q is not a directory", dir)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("directory mode = %04o, want 0700 - a leftover after an abrupt exit must sit inside a directory no other user can enter", perm)
	}
	if base := filepath.Base(dir); !strings.HasPrefix(base, "nexus-secrets-") {
		t.Errorf("directory name = %q, want a nexus-secrets- prefix", base)
	}
}

// TestFileSecret_PathCarriesNeitherKeyNorValue pins the property that keeps the
// key name and the secret value off the filesystem: both path components are
// SHA-256 hashes.
func TestFileSecret_PathCarriesNeitherKeyNorValue(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", `{"tls.key":{"value":"PEM DATA","version":1,"type":"file"}}`))

	client := newHardeningClient(t, srv, nil)

	path, ok := client.GetSecretFilePath("tls.key")
	if !ok {
		t.Fatal("expected a materialised path")
	}
	for _, fragment := range []string{"tls.key", "tls", "PEM DATA", "PEM"} {
		if strings.Contains(path, fragment) {
			t.Errorf("path %q contains %q in plaintext", path, fragment)
		}
	}
}

// TestFileSecret_NoDirectoryWithoutFileSecrets pins the laziness of the secret
// directory: a client whose service has no file-type secrets leaves nothing on
// disk at all, and a failed construction has nothing to leak.
func TestFileSecret_NoDirectoryWithoutFileSecrets(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", `{"plain":{"value":"shhh","version":1,"type":"text"}}`))

	client := newHardeningClient(t, srv, nil)

	client.fileMu.Lock()
	dir := client.fileDir
	client.fileMu.Unlock()
	if dir != "" {
		t.Errorf("a client with no file-type secrets created %q", dir)
	}
}

// The mode-inheritance and planted-symlink cases the deterministic file names used
// to expose are covered by TestFileSecret_PlantedEntriesAreNeitherModifiedNorFollowed:
// names are now random and every file is created with O_EXCL.

// TestFileSecret_PathsAreClientScoped: two clients holding the same secret must
// resolve to different paths - otherwise whichever closes first unlinks the
// file the other is still handing out, across processes as well as within one.
func TestFileSecret_PathsAreClientScoped(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", `{"tls.key":{"value":"PEM DATA","version":1,"type":"file"}}`))

	first := newHardeningClient(t, srv, nil)
	second := newHardeningClient(t, srv, nil)

	pathA, okA := first.GetSecretFilePath("tls.key")
	pathB, okB := second.GetSecretFilePath("tls.key")
	if !okA || !okB {
		t.Fatal("both clients should have materialised the secret")
	}
	if pathA == pathB {
		t.Fatalf("both clients resolved to %q - closing either one would delete the other's file", pathA)
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pathB); err != nil {
		t.Errorf("closing one client removed the other's file: %v", err)
	}
}

// ── Exact numbers ───────────────────────────────────────────────────────────

// TestGetConfig_LargeIntegerIsExact pins the reason config numbers are
// json.Number: float64 has a 53-bit mantissa, so 2^53+1 is not representable and
// would come back as 2^53 with nothing to indicate the value changed.
func TestGetConfig_LargeIntegerIsExact(t *testing.T) {
	t.Parallel()
	const big = "9007199254740993" // 2^53 + 1
	srv := hardeningServer(t, syncBody(`{"snowflake":{"value":`+big+`,"source":"service"}}`, ""))

	client := newHardeningClient(t, srv, nil)

	raw, ok := client.GetConfig("snowflake")
	if !ok {
		t.Fatal("config missing")
	}
	num, isNumber := raw.(json.Number)
	if !isNumber {
		t.Fatalf("GetConfig returned %T, want json.Number", raw)
	}
	if num.String() != big {
		t.Errorf("GetConfig = %s, want %s", num, big)
	}
	got, err := num.Int64()
	if err != nil {
		t.Fatalf("Int64: %v", err)
	}
	if got != 9007199254740993 {
		t.Errorf("Int64 = %d, want 9007199254740993", got)
	}

	typed, err := GetConfigAs[int64](client, "snowflake")
	if err != nil {
		t.Fatalf("GetConfigAs: %v", err)
	}
	if typed != 9007199254740993 {
		t.Errorf("GetConfigAs[int64] = %d, want 9007199254740993", typed)
	}
}

func TestGetConfigAs(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody(`{"db.endpoint":{"value":{"host":"db.internal","port":5432},"source":"service"},"retries":{"value":3,"source":"service"}}`, ""))

	client := newHardeningClient(t, srv, nil)

	type endpoint struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	got, err := GetConfigAs[endpoint](client, "db.endpoint")
	if err != nil {
		t.Fatalf("GetConfigAs: %v", err)
	}
	if got.Host != "db.internal" || got.Port != 5432 {
		t.Errorf("got %+v", got)
	}

	if _, err := GetConfigAs[endpoint](client, "nope"); !errors.Is(err, ErrConfigNotFound) {
		t.Errorf("missing key should give ErrConfigNotFound, got %v", err)
	}
	if _, err := GetConfigAs[endpoint](client, "retries"); err == nil {
		t.Error("decoding a number into a struct should fail rather than yield a zero value")
	}
}

// ── Observer faults ─────────────────────────────────────────────────────────

// panickingObserver panics in every hook.
type panickingObserver struct{ hits atomic.Int32 }

func (p *panickingObserver) OnConnected()                    { p.hits.Add(1); panic("OnConnected") }
func (p *panickingObserver) OnDisconnected(error)            { p.hits.Add(1); panic("OnDisconnected") }
func (p *panickingObserver) OnEvent(string)                  { p.hits.Add(1); panic("OnEvent") }
func (p *panickingObserver) OnReconnectAttempt(int)          { p.hits.Add(1); panic("OnReconnectAttempt") }
func (p *panickingObserver) OnFallback(string)               { p.hits.Add(1); panic("OnFallback") }
func (p *panickingObserver) OnQuarantined(string, time.Time) { p.hits.Add(1); panic("OnQuarantined") }

// TestObserver_PanicIsContainedAndReported: an unguarded panic here would not
// merely break the stream. It happens on a goroutine the SDK started, a panic can
// only be recovered on the goroutine that raised it, so it would terminate the
// consumer's whole process - the test binary included.
func TestObserver_PanicIsContainedAndReported(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", ""))

	var logs safeBuffer
	obs := &panickingObserver{}
	client := newHardeningClient(t, srv, func(cfg *Config) {
		cfg.Observer = obs
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})

	// OnConnected panics on the stream goroutine.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && obs.hits.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if obs.hits.Load() == 0 {
		t.Fatal("observer was never called")
	}
	// The record is written after the recover, on the stream goroutine: wait for it
	// rather than read the log the instant the hook ran.
	waitFor(t, func() bool { return strings.Contains(logs.String(), "OnConnected") })

	// Drive every remaining hook directly - all six must be contained.
	client.obsDisconnected(errors.New("boom"))
	client.obsEvent("config.updated")
	client.obsReconnectAttempt(1)
	client.obsFallback(FallbackReasonMaxErrors)
	client.obsQuarantined("abuse", time.Now())

	// Reaching this line at all is the assertion: the process is still alive.
	out := logs.String()
	for _, hook := range []string{"OnConnected", "OnDisconnected", "OnEvent", "OnReconnectAttempt", "OnFallback", "OnQuarantined"} {
		if !strings.Contains(out, hook) {
			t.Errorf("the panic in %s was absorbed without being reported - per the OpenTelemetry error-handling specification a suppressed error must still be logged", hook)
		}
	}
}

// TestObserverCallsGoThroughTheGuard is a shape test: it fails if any file other
// than observer.go reaches c.observer directly. One unguarded call site is enough
// to bring the process-killing behaviour back, so the guarantee is enforced
// structurally rather than by review.
func TestObserverCallsGoThroughTheGuard(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if !isGuardedSourceFile(e) {
			continue
		}
		for _, method := range directObserverCalls(t, name) {
			t.Errorf("%s calls c.observer.%s directly - route it through dispatchObserver (see observer.go) so a panicking consumer callback cannot kill the process", name, method)
		}
	}
}

// isGuardedSourceFile reports whether a directory entry is a shipped source file that
// the guard rule applies to. observer.go is where the guard lives, so it is exempt.
func isGuardedSourceFile(e os.DirEntry) bool {
	name := e.Name()
	return !e.IsDir() &&
		strings.HasSuffix(name, ".go") &&
		!strings.HasSuffix(name, "_test.go") &&
		name != "observer.go"
}

// directObserverCalls returns the observer method names invoked as c.observer.X in the
// named file.
func directObserverCalls(t *testing.T, filename string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filename, nil, 0)
	if err != nil {
		t.Fatalf("parsing %s: %v", filename, err)
	}
	var found []string
	ast.Inspect(file, func(n ast.Node) bool {
		if method, ok := observerMethodName(n); ok {
			found = append(found, method)
		}
		return true
	})
	return found
}

// observerMethodName matches the selector expression c.observer.Method and returns the
// method name.
func observerMethodName(n ast.Node) (string, bool) {
	sel, ok := n.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	inner, ok := sel.X.(*ast.SelectorExpr)
	if !ok || inner.Sel.Name != "observer" {
		return "", false
	}
	recv, ok := inner.X.(*ast.Ident)
	if !ok || recv.Name != "c" {
		return "", false
	}
	return sel.Sel.Name, true
}

// ── Secrets never reach the log ─────────────────────────────────────────────

type safeBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestLogger_NeverCarriesSecretValues drives a sync holding both a text and a
// file secret through a capturing handler at debug level and fails if either
// value appears anywhere in the output. Key names are not values and may appear.
func TestLogger_NeverCarriesSecretValues(t *testing.T) {
	t.Parallel()
	const textSecret = "s3cr3t-text-value-do-not-log"
	fileSecret := "-----BEGIN " + "PRIVATE KEY-----do-not-log"
	srv := hardeningServer(t, syncBody("",
		fmt.Sprintf(`{"db.password":{"value":%q,"version":1,"type":"text"},"tls.key":{"value":%q,"version":1,"type":"file"}}`,
			textSecret, fileSecret)))
	defer srv.Close()

	var logs safeBuffer
	client := newHardeningClient(t, srv, func(cfg *Config) {
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	if _, err := client.GetSecret("db.password"); err != nil {
		t.Fatal(err)
	}
	if _, ok := client.GetSecretFilePath("tls.key"); !ok {
		t.Fatal("expected a materialised file secret")
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}

	out := logs.String()
	if out == "" {
		t.Fatal("captured no log output - the test would pass vacuously")
	}
	for _, forbidden := range []string{textSecret, fileSecret} {
		if strings.Contains(out, forbidden) {
			t.Errorf("%q reached the log: %s", forbidden, out)
		}
	}
}

// ── Construction-time validation ────────────────────────────────────────────

func TestNewClient_RejectsInvalidConfig(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", ""))

	for _, tc := range []struct {
		name    string
		mutate  func(*Config)
		mustSay string
	}{
		{"negative TTL", func(c *Config) { c.TTL = -time.Second }, "TTL"},
		// TTL: 60 is the realistic slip - it compiles and means 60 nanoseconds.
		{"TTL missing its unit", func(c *Config) { c.TTL = 60 }, "nanoseconds"},
		{"zero cooldown entry", func(c *Config) { c.SSEReconnectCooldown = []int{0} }, "SSEReconnectCooldown[0]"},
		{"negative cooldown entry", func(c *Config) { c.SSEReconnectCooldown = []int{-5} }, "SSEReconnectCooldown[0]"},
		{"cooldown over the cap", func(c *Config) { c.SSEReconnectCooldown = []int{5, 9999} }, "9999"},
		{"empty cooldown slice", func(c *Config) { c.SSEReconnectCooldown = []int{} }, "SSEReconnectCooldown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{BaseURL: srv.URL, APIKey: hardeningKey, HTTPClient: srv.Client()}
			tc.mutate(&cfg)
			client, err := NewClient(context.Background(), cfg)
			if err == nil {
				_ = client.Close()
				t.Fatalf("%s was accepted - a value the SDK silently rewrites looks applied while behaving differently", tc.name)
			}
			if !strings.Contains(err.Error(), tc.mustSay) {
				t.Errorf("error should name the offending value (%q), got: %v", tc.mustSay, err)
			}
		})
	}
}

// ── Background sync backoff ─────────────────────────────────────────────────

// TestBackgroundSync_BacksOffOnFailure: Sync advances the cache clock only on
// success, so a failing backend left the cache permanently expired and every read
// started another attempt as soon as the previous one finished. The request rate
// was bounded by how often the application read, not by anything the SDK chose.
func TestBackgroundSync_BacksOffOnFailure(t *testing.T) {
	t.Parallel()
	var syncs atomic.Int32
	var failing atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		n := syncs.Add(1)
		if n > 1 {
			failing.Store(true)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(syncBody("", "")))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := newHardeningClient(t, srv, func(c *Config) { c.TTL = time.Millisecond })

	// Hammer the cache the way a busy handler would. With no backoff every one of
	// these reads gets its own sync attempt.
	deadline := time.Now().Add(700 * time.Millisecond)
	reads := 0
	for time.Now().Before(deadline) {
		client.GetConfig("anything")
		reads++
	}
	// Let the last attempt land.
	time.Sleep(50 * time.Millisecond)

	if !failing.Load() {
		t.Fatal("the backend never returned an error - the test proved nothing")
	}
	// 700 ms with a 1 s → 2 s → 4 s schedule allows the initial sync plus at most
	// two more attempts. Without the backoff this number tracks `reads`.
	if got := syncs.Load(); got > 4 {
		t.Errorf("%d sync attempts from %d reads - the failure backoff is not holding", got, reads)
	}
}

// ── Stream liveness ─────────────────────────────────────────────────────────

// TestStream_IdleConnectionIsDetected: a connection that is black-holed rather
// than closed - an idle flow reaped by a load balancer, a wedged server - leaves
// the read blocking with no deadline of its own. The SDK would report a healthy
// stream forever while receiving nothing.
func TestStream_IdleConnectionIsDetected(t *testing.T) {
	t.Parallel()
	var connects atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(syncBody("", "")))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		connects.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Accept the connection and then send nothing at all - no events, no
		// keepalives - until the client gives up on us.
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	var disconnects atomic.Int32
	obs := &countingObserver{disconnected: &disconnects}

	client := newHardeningClient(t, srv, func(c *Config) {
		c.Observer = obs
		c.StreamIdleTimeout = 150 * time.Millisecond
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if connects.Load() >= 2 && disconnects.Load() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if disconnects.Load() == 0 {
		t.Error("a silent connection was never reported as disconnected - the SDK kept claiming a live stream")
	}
	if connects.Load() < 2 {
		t.Errorf("expected a reconnect after the idle timeout, got %d connects", connects.Load())
	}
	_ = client
}

// Keepalive comments reset the idle deadline: the run outlasts the deadline, and the
// gap between pings leaves room for a loaded runner's scheduling delay.
func TestStreamIdleTimeout_KeepalivesKeepTheStreamOpen(t *testing.T) {
	t.Parallel()
	var connects atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(syncBody("", "")))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		connects.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		f, _ := w.(http.Flusher)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				_, _ = w.Write([]byte(": ping\n\n"))
				if f != nil {
					f.Flush()
				}
			}
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	var disconnects atomic.Int32
	client := newHardeningClient(t, srv, func(c *Config) {
		c.Observer = &countingObserver{disconnected: &disconnects}
		c.StreamIdleTimeout = time.Second
	})

	time.Sleep(3 * time.Second)

	if disconnects.Load() != 0 || connects.Load() != 1 {
		t.Fatalf("keepalives must hold the stream open: %d disconnects, %d connects", disconnects.Load(), connects.Load())
	}
	_ = client
}

// A connection that stays up past streamStableAfter starts the failure count over:
// two refused attempts, then a long-lived connection the server drops, must
// reconnect on the first backoff step rather than falling back to the polling
// schedule. (A drop sooner than that counts as a failure - see
// TestStream_FlappingConnectionBacksOff.)
func TestRunStream_AStableConnectionStartsTheFailureCountOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fb := &fakeBackend{streamFn: func(n int, ctx context.Context, w *io.PipeWriter) (int, string) {
			switch n {
			case 1, 2:
				return http.StatusServiceUnavailable, ``
			case 3:
				go func() {
					time.Sleep(streamStableAfter + time.Second)
					_ = w.Close() // a server-side close after a healthy stretch
				}()
			}
			return http.StatusOK, ""
		}}
		var fallbacks atomic.Int32
		c := newBubbleClient(t, fb, &fallbackCounter{fallbacks: &fallbacks}, -1)
		defer c.Close()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		fb.mu.Lock()
		defer fb.mu.Unlock()
		if len(fb.connects) != 4 || fallbacks.Load() != 0 {
			t.Fatalf("connects = %d, fallbacks = %d: the drop after a stable connection must not complete a strike run", len(fb.connects), fallbacks.Load())
		}
		if gap := fb.connects[3].Sub(fb.connects[2]); gap > streamStableAfter+2*time.Second {
			t.Fatalf("reconnect after the drop took %v from the connect, want the first backoff step after it", gap)
		}
	})
}

type fallbackCounter struct {
	NoopStreamObserver
	fallbacks *atomic.Int32
}

func (f *fallbackCounter) OnFallback(string) { f.fallbacks.Add(1) }

// countingObserver counts disconnects and ignores everything else.
type countingObserver struct{ disconnected *atomic.Int32 }

func (o *countingObserver) OnConnected()                    {}
func (o *countingObserver) OnDisconnected(error)            { o.disconnected.Add(1) }
func (o *countingObserver) OnEvent(string)                  {}
func (o *countingObserver) OnReconnectAttempt(int)          {}
func (o *countingObserver) OnFallback(string)               {}
func (o *countingObserver) OnQuarantined(string, time.Time) {}

// ── Bounded response decoding ───────────────────────────────────────────────

// TestSync_BoundsTheResponseBody: the two largest responses the SDK decodes had
// no limit while the smaller ones did. A malfunctioning endpoint could grow the
// SDK's memory for as long as it kept writing.
func TestSync_BoundsTheResponseBody(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// A syntactically open-ended object, padded well past the limit.
		_, _ = w.Write([]byte(`{"configs":{"k":{"value":"`))
		chunk := strings.Repeat("A", 64*1024)
		for range 40 { // ~2.5 MiB, comfortably over the 1 MiB bound
			if _, err := w.Write([]byte(chunk)); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	_, err := NewClient(context.Background(), Config{
		BaseURL:    srv.URL,
		APIKey:     hardeningKey,
		HTTPClient: srv.Client(),
	})
	if err == nil {
		t.Fatal("an oversized sync body was accepted")
	}
	if !errors.Is(err, ErrSyncFailed) {
		t.Errorf("expected ErrSyncFailed, got %v", err)
	}
}

// ── Close releases what the SDK owns ────────────────────────────────────────

func TestClose_RemovesSecretFilesAndReleasesOwnedClients(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", `{"tls.key":{"value":"PEM","version":1,"type":"file"}}`))

	// No HTTPClient in the config, so the SDK builds and therefore owns the clients.
	client, err := NewClient(context.Background(), Config{
		BaseURL: srv.URL,
		APIKey:  hardeningKey,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if !client.ownsClients {
		t.Fatal("the SDK should own clients it built itself")
	}
	// An SDK-built client must not inherit the process-global transport: the SDK's
	// long-lived stream would then share a connection pool with everything else the
	// application does.
	if client.httpClient.Transport == http.DefaultTransport {
		t.Error("the SDK is using http.DefaultTransport")
	}

	path, ok := client.GetSecretFilePath("tls.key")
	if !ok {
		t.Fatal("expected a materialised path")
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("secret file survived Close: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the secret directory survived Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Errorf("Close must be idempotent: %v", err)
	}
}

// TestFileSecret_SyncAfterCloseLeavesNoDirectory: a Sync call on a closed
// client must not re-create the secret directory - Close is the last cleanup
// point, so anything written after it would sit on disk forever.
func TestFileSecret_SyncAfterCloseLeavesNoDirectory(t *testing.T) {
	t.Parallel()
	srv := hardeningServer(t, syncBody("", `{"tls.key":{"value":"PEM DATA","version":1,"type":"file"}}`))

	client := newHardeningClient(t, srv, nil)

	if _, ok := client.GetSecretFilePath("tls.key"); !ok {
		t.Fatal("expected a materialised path")
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}

	// Misuse, but it must fail safe: the sync itself may succeed over the
	// still-usable HTTP client, and nothing may reach disk.
	_ = client.Sync(context.Background())

	client.fileMu.Lock()
	dir := client.fileDir
	client.fileMu.Unlock()
	if dir != "" {
		t.Errorf("a Sync after Close re-created the secret directory %q", dir)
	}
	if path, ok := client.GetSecretFilePath("tls.key"); ok {
		t.Errorf("a Sync after Close re-materialised the secret at %q", path)
	}
}

// TestBillingOverdue_ThrottlesRatherThanHalts: the background loop must retry
// on its own after billingRetryInterval, not stay suspended until an external
// Sync call - six of the seven Nexus SDKs with a background loop already do
// this, and the client must recover the moment the tenant's invoices are
// settled without the caller having to notice and act.
func TestBillingOverdue_ThrottlesRatherThanHalts(t *testing.T) {
	t.Parallel()

	var billing atomic.Bool
	var syncCalls atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		syncCalls.Add(1)
		if billing.Load() {
			w.WriteHeader(http.StatusPaymentRequired)
			return
		}
		w.Header().Set("Content-Type", "application/json")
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

	const retryInterval = 400 * time.Millisecond
	client, err := NewClient(context.Background(), Config{
		BaseURL:                  srv.URL,
		APIKey:                   hardeningKey,
		HTTPClient:               srv.Client(),
		TTL:                      time.Millisecond,
		testBillingRetryInterval: retryInterval,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	// Let the 1ms TTL comfortably expire before relying on it.
	time.Sleep(10 * time.Millisecond)
	callsAfterInit := syncCalls.Load()

	// Flip to billing and force one 402 through the background loop.
	billing.Store(true)
	client.GetConfig("anything")
	waitFor(t, client.BillingOverdue)
	callsAfterFirst402 := syncCalls.Load()
	if callsAfterFirst402 <= callsAfterInit {
		t.Fatalf("expected the 402 to reach the server, calls %d -> %d", callsAfterInit, callsAfterFirst402)
	}

	// Well inside retryInterval: a read must not trigger another attempt.
	client.GetConfig("anything")
	time.Sleep(20 * time.Millisecond)
	if got := syncCalls.Load(); got != callsAfterFirst402 {
		t.Fatalf("expected no sync attempt inside the throttle window, calls %d -> %d", callsAfterFirst402, got)
	}

	// Billing clears server-side; the client must notice on its own, with no
	// Sync call from the test.
	billing.Store(false)
	time.Sleep(retryInterval + 50*time.Millisecond)
	client.GetConfig("anything")
	waitFor(t, func() bool { return syncCalls.Load() > callsAfterFirst402 && !client.BillingOverdue() })
}
