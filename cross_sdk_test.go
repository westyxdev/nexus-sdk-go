package nexus

// Cross-SDK anomaly checks: questions earlier SDK rounds raised, answered here by
// measurement. Each test names the question it answers.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// X1: a hold learned on any explicit path stops the background refresh, and a
// quarantine or lockdown learned there refuses the other explicit paths too.
func TestHold_MatrixEveryPathEveryReason(t *testing.T) {
	t.Parallel()
	refusals := map[string]func(*fakeClock) reply{
		"quarantine": func(c *fakeClock) reply {
			return reply{429, fmt.Sprintf(quarantineBodyFmt, c.Now().Add(time.Hour).Format(time.RFC3339))}
		},
		"lockdown":     func(*fakeClock) reply { return reply{423, `{"error":"service_locked"}`} },
		"env-disabled": func(*fakeClock) reply { return reply{403, `{"error":"environment_disabled"}`} },
		"billing":      func(*fakeClock) reply { return reply{402, `{"error":"payment_required"}`} },
		"unauthorized": func(*fakeClock) reply { return reply{401, `{"error":"unauthorized"}`} },
		"tenant":       func(*fakeClock) reply { return reply{410, `{"error":"tenant_deleted"}`} },
	}
	paths := map[string]struct {
		endpoint string
		call     func(context.Context, *Client) error
	}{
		"sync": {"/v1/sync", func(ctx context.Context, c *Client) error { return c.Sync(ctx) }},
		"evaluate-ab": {"/v1/flags/evaluate-ab", func(ctx context.Context, c *Client) error {
			_, err := c.EvaluateAB(ctx, []string{"f"}, "u", nil)
			return err
		}},
		"write": {"/v1/secrets", func(ctx context.Context, c *Client) error { return c.SetSecret(ctx, "k", "v") }},
	}
	for rname, mk := range refusals {
		for pname, path := range paths {
			t.Run(rname+"/"+pname, func(t *testing.T) {
				t.Parallel()
				checkHoldFromPath(t, rname, mk, pname, path.endpoint, path.call)
			})
		}
	}
}

// checkHoldFromPath answers the refusal mk on endpoint, triggers it through call
// and checks that the hold stops background syncs - and, for a quarantine or a
// lockdown, the other explicit paths.
func checkHoldFromPath(t *testing.T, rname string, mk func(*fakeClock) reply, pname, endpoint string, call func(context.Context, *Client) error) {
	t.Helper()
	clock := newFakeClock()
	srv := newScriptedServer(t, func(p string, count int) (reply, bool) {
		if p == endpoint && (p != "/v1/sync" || count == 2) {
			return mk(clock), true
		}
		return reply{}, false
	})
	c := heldClient(t, srv, clock)
	_ = call(t.Context(), c)
	if c.HaltReason() == HaltNone {
		t.Fatalf("no hold learned from %s", pname)
	}
	syncs := srv.count("/v1/sync")
	clock.Advance(2 * time.Second)
	for range 50 {
		_, _ = c.GetConfig("k")
	}
	time.Sleep(30 * time.Millisecond)
	if got := srv.count("/v1/sync"); got != syncs {
		t.Fatalf("%d background syncs after a hold learned from %s", got-syncs, pname)
	}
	if rname != "quarantine" && rname != "lockdown" {
		return
	}
	before := srv.count("/v1/flags/evaluate-ab") + srv.count("/v1/secrets")
	_, _ = c.EvaluateAB(t.Context(), []string{"f"}, "u", nil)
	_ = c.SetSecret(t.Context(), "k", "v")
	if after := srv.count("/v1/flags/evaluate-ab") + srv.count("/v1/secrets"); after != before {
		t.Fatalf("%d explicit requests sent during a %s learned from %s", after-before, rname, pname)
	}
}

// X3: a timer or retry decision reads the clock once. A function may read it more
// than once only when the readings belong to different moments - before a request
// and after its response - and then it is listed here with that reason.
func TestNoDoubleClockReads(t *testing.T) {
	allowed := map[string]string{
		"syncOnce":             "the hold check before the request, the TTL clock and the classifier after the response",
		"write":                "the hold check before the request, the classifier after the response",
		"EvaluateAB":           "the hold check before the request, the classifier after the response",
		"obtainSession":        "the session's issue time, then the classifier after the exchange response",
		"connectAndReadStream": "connection time and end time of the same connection",
		"clock":                "the clock itself: the test override or time.Now",
	}
	fset, files := parseModuleSources(t)
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if _, ok := allowed[fn.Name.Name]; !ok {
				if reads := clockReads(fn.Body); reads > 1 {
					t.Errorf("%s: %s reads the clock %d times - take one reading and pass it down", fset.Position(fn.Pos()), fn.Name.Name, reads)
				}
			}
		}
	}
}

// parseModuleSources parses every non-test Go file in dirs - by default the three
// modules.
func parseModuleSources(t *testing.T, dirs ...string) (*token.FileSet, []*ast.File) {
	t.Helper()
	if len(dirs) == 0 {
		dirs = []string{".", "openfeature", "wifaws"}
	}
	fset := token.NewFileSet()
	var out []*ast.File
	for _, dir := range dirs {
		names, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, f)
		}
	}
	return fset, out
}

// clockReads counts the clock readings in a function body: time.Now, time.Since,
// time.Until and the client's clock / now. A closure is its own decision.
func clockReads(body *ast.BlockStmt) int {
	reads := 0
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && isClockRead(sel) {
			reads++
		}
		return true
	})
	return reads
}

func isClockRead(sel *ast.SelectorExpr) bool {
	if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" {
		switch sel.Sel.Name {
		case "Now", "Since", "Until":
			return true
		}
	}
	return sel.Sel.Name == "clock" || sel.Sel.Name == "now"
}

// panickingHandler is a consumer slog handler that panics on every record once
// armed.
type panickingHandler struct{ armed *atomic.Bool }

func (panickingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h panickingHandler) Handle(context.Context, slog.Record) error {
	if h.armed.Load() {
		panic("the consumer's handler")
	}
	return nil
}
func (h panickingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h panickingHandler) WithGroup(string) slog.Handler      { return h }

// X9: a panic on an SDK goroutine - a subscriber, an observer, the consumer's own
// log handler reporting it - never ends the process. The test binary is the
// process: an unrecovered panic on a background goroutine would fail everything.
func TestBackgroundPanicsAreContained(t *testing.T) {
	t.Parallel()
	var syncs atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sync":
			if syncs.Add(1) > 1 {
				w.WriteHeader(http.StatusInternalServerError) // a background failure the SDK logs
				return
			}
			_, _ = w.Write([]byte(syncBody(`{"k":{"value":"v","source":"service"}}`, "")))
		case "/v1/stream":
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			fmt.Fprint(w, "event: config.updated\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	}))
	t.Cleanup(srv.Close)
	var armed atomic.Bool
	c, err := NewClient(t.Context(), Config{
		BaseURL: srv.URL, APIKey: hardeningKey, TTL: time.Millisecond,
		Logger: slog.New(panickingHandler{armed: &armed}), Observer: &bgPanicObserver{},
	})
	if err != nil {
		t.Fatal(err)
	}
	armed.Store(true) // from here on only the SDK's own goroutines log
	t.Cleanup(func() { _ = c.Close() })
	c.Subscribe(func() { panic("the consumer's subscriber") })
	for range 20 {
		_, _ = c.GetConfig("k")
		time.Sleep(5 * time.Millisecond)
	}
	waitFor(t, func() bool { return syncs.Load() >= 3 })
}

type bgPanicObserver struct{ NoopStreamObserver }

func (*bgPanicObserver) OnConnected()   { panic("the consumer's observer") }
func (*bgPanicObserver) OnEvent(string) { panic("the consumer's observer") }

// X13: the same config value comes back the same through every accessor.
func TestValueFidelity_EveryAccessor(t *testing.T) {
	t.Parallel()
	fs := newFixtureServer(t, func(int) string { return "secret_key" })
	c := fixtureClient(t, fs, nil)
	all := c.GetAllConfigs()
	for _, key := range []string{"big", "big_in_list", "limits", "nothing", "empty", "enabled", "greeting", "huge_float"} {
		one, ok := c.GetConfig(key)
		if !ok {
			t.Fatalf("%s missing", key)
		}
		if !reflect.DeepEqual(one, all[key]) {
			t.Errorf("%s: GetConfig %#v != GetAllConfigs %#v", key, one, all[key])
		}
		raw, err := GetConfigAs[json.RawMessage](c, key)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		var back any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&back); err != nil || !reflect.DeepEqual(back, one) {
			t.Errorf("%s: GetConfigAs raw bytes decode to %#v, GetConfig gave %#v", key, back, one)
		}
	}
}

// X14: a multi-byte UTF-8 value split across TCP chunks arrives intact.
func TestSync_MultiByteSplitAcrossChunks(t *testing.T) {
	t.Parallel()
	value := "árvíztűrő tükörfúrógép - 東京 - 🔐"
	body := syncBody(fmt.Sprintf(`{"k":{"value":%q,"source":"service"}}`, value), "")
	i := strings.Index(body, "🔐") + 2 // inside the four-byte rune
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sync" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		_, _ = w.Write([]byte(body[:i]))
		w.(http.Flusher).Flush()
		time.Sleep(10 * time.Millisecond)
		_, _ = w.Write([]byte(body[i:]))
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if got, _ := c.GetConfig("k"); got != value {
		t.Fatalf("value = %q, want %q", got, value)
	}
}

// X17: no process-global HTTP state is borrowed - not the default transport, not
// the default client, not a client without a transport of its own.
func TestNoDefaultTransport(t *testing.T) {
	fset, files := parseModuleSources(t)
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if name, ok := globalHTTPUse(n); ok {
					t.Errorf("%s: uses http.%s", fset.Position(n.Pos()), name)
				}
			case *ast.CompositeLit:
				if isHTTPClientLit(n) && !hasField(n, "Transport") {
					t.Errorf("%s: an http.Client without its own Transport uses http.DefaultTransport", fset.Position(n.Pos()))
				}
			}
			return true
		})
	}
}

// globalHTTPUse reports a reference to net/http's process-global client state.
func globalHTTPUse(sel *ast.SelectorExpr) (string, bool) {
	if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "http" {
		return "", false
	}
	switch sel.Sel.Name {
	case "DefaultTransport", "DefaultClient", "Get", "Post", "Head", "PostForm":
		return sel.Sel.Name, true
	}
	return "", false
}

func isHTTPClientLit(lit *ast.CompositeLit) bool {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Client" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "http"
}

func hasField(lit *ast.CompositeLit, field string) bool {
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == field {
				return true
			}
		}
	}
	return false
}
