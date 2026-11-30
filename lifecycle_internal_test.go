package nexus

import (
	"errors"
	"go/ast"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// lockedStreamServer answers /v1/stream with 423 service_locked, so the client's own
// stream goroutine ends early, and counts /v1/sync requests from then on.
func lockedStreamServer(t *testing.T, syncs *atomic.Int64) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		syncs.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(syncBody(`{"k":{"value":"v","source":"service"}}`, "")))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusLocked)
		_, _ = w.Write([]byte(`{"error":"service_locked"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// Once the stream goroutine has returned, nothing else holds the background group
// open, so a TTL refresh started by a read must not race Close's wait - and nothing
// may reach the server after Close has returned.
func TestClose_AfterStreamExitDoesNotRaceBackgroundStart(t *testing.T) {
	var serverSyncs atomic.Int64
	srv := lockedStreamServer(t, &serverSyncs)
	// Counted where a request starts, on the client: a request sent before Close
	// may still be handled by the server after Close has returned.
	var syncs atomic.Int64
	transport := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/v1/sync" {
			syncs.Add(1)
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	c, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey, TTL: time.Millisecond,
		HTTPClient: &http.Client{Transport: transport}})
	if err != nil {
		t.Fatal(err)
	}
	// Stop the stream goroutines so nothing else holds the background group open:
	// the state in which a TTL refresh's registration used to race Close's wait.
	c.streamCancel()
	deadline := time.Now().Add(5 * time.Second)
	for c.liveWorkers.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the stream goroutines never returned")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// A lockdown hold would stop the background refresh; clear it so reads start one.
	c.syncSucceeded()

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 125 {
				_, _ = c.GetConfig("k")
			}
		})
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	after := syncs.Load()
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	if got := syncs.Load(); got != after {
		t.Fatalf("%d sync requests started after Close returned", got-after)
	}
}

// Every Close caller - not only the first - returns after cleanup has finished.
func TestClose_ConcurrentCallersAllWaitForCleanup(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			// The background refresh: hold it until Close has started.
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(syncBody("", `{"tls.key":{"value":"PEM","version":1,"type":"file"}}`)))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	c, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey, TTL: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	c.fileMu.Lock()
	dir := c.fileDir
	c.fileMu.Unlock()
	if dir == "" {
		t.Fatal("the file-type secret was not materialised")
	}
	time.Sleep(5 * time.Millisecond)
	_, _ = c.GetConfig("anything") // start the held background refresh

	var wg sync.WaitGroup
	results := make([]error, 16)
	existed := make([]bool, 16)
	for i := range 16 {
		wg.Go(func() {
			results[i] = c.Close()
			_, statErr := os.Stat(dir)
			existed[i] = !errors.Is(statErr, fs.ErrNotExist)
		})
	}
	wg.Wait()
	for i := range 16 {
		if existed[i] {
			t.Errorf("Close caller %d returned while the secret directory still existed", i)
		}
		if !errors.Is(results[i], results[0]) {
			t.Errorf("Close caller %d got %v, caller 0 got %v", i, results[i], results[0])
		}
	}
}

// Close reports a directory it could not remove, without naming the directory or
// any file in it, and errors.Is still reaches the cause. A seam rather than a
// chmod: the CI images run tests as root, which ignores directory permissions.
func TestClose_ReturnsDirectoryRemovalError(t *testing.T) {
	srv := hardeningServer(t, syncBody("", `{"tls.key":{"value":"PEM","version":1,"type":"file"}}`))
	c, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey})
	if err != nil {
		t.Fatal(err)
	}
	c.fileMu.Lock()
	dir := c.fileDir
	c.fileMu.Unlock()
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	c.removeAll = func(d string) error {
		return &fs.PathError{Op: "unlinkat", Path: filepath.Join(d, "nexus-x"), Err: fs.ErrPermission}
	}

	err = c.Close()
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("Close = %v, want an error matching fs.ErrPermission", err)
	}
	if msg := err.Error(); strings.Contains(msg, dir) || strings.Contains(msg, "nexus-x") {
		t.Fatalf("Close's error names the directory or a file: %q", msg)
	}
	if again := c.Close(); !errors.Is(again, err) {
		t.Fatalf("a second Close returned %v, want the first call's %v", again, err)
	}
}

func TestClose_ClearsSubscribers(t *testing.T) {
	srv := hardeningServer(t, syncBody("", ""))
	c, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	c.Subscribe(func() { calls.Add(1) })
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c.subMu.Lock()
	n := len(c.subscribers)
	c.subMu.Unlock()
	if n != 0 {
		t.Fatalf("%d subscribers survive Close", n)
	}
	c.Subscribe(func() { calls.Add(1) })
	c.notifySubscribers()
	if calls.Load() != 0 {
		t.Fatal("a subscriber was called after Close")
	}
}

func TestSync_AfterCloseReturnsErrClosed(t *testing.T) {
	var syncs atomic.Int64
	srv := lockedStreamServer(t, &syncs)
	c, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	before := syncs.Load()
	if err := c.Sync(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Sync after Close = %v, want ErrClosed", err)
	}
	if syncs.Load() != before {
		t.Fatal("Sync after Close sent a request")
	}
}

// Close waits on the client's own group, so every goroutine the client starts has
// to go through goBackground: a stray `go` statement, or a direct Add / Go on the
// group, is a goroutine Close does not wait for.
func TestBackgroundGoroutines_OnlyThroughGoBackground(t *testing.T) {
	fset, files := parseModuleSources(t, ".")
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "goBackground" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if what := strayGoroutine(n); what != "" {
					t.Errorf("%s: %s %s outside goBackground", fset.Position(n.Pos()), fn.Name.Name, what)
				}
				return true
			})
		}
	}
}

// strayGoroutine names what n does that only goBackground may: a go statement, or a
// direct Add / Go / Done on the client's group. "" when neither.
func strayGoroutine(n ast.Node) string {
	switch n := n.(type) {
	case *ast.GoStmt:
		return "starts a goroutine"
	case *ast.SelectorExpr:
		if inner, ok := n.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "bgWG" {
			switch n.Sel.Name {
			case "Add", "Go", "Done":
				return "uses bgWG." + n.Sel.Name
			}
		}
	}
	return ""
}

// roundTripperFunc adapts a function to http.RoundTripper.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
