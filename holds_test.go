package nexus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock is a settable clock for the hold logic. The HTTP traffic in these tests
// is real; only the client's own time decisions read this clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)}
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

// bareClient is a Client with only what classifyResponse needs.
func bareClient(clock *fakeClock) *Client {
	l := resolveLogger(nil)
	return &Client{now: clock.Now, holdInterval: holdDuration, log: l, streamLog: l, observer: NoopStreamObserver{}}
}

// reply is one scripted response.
type reply struct {
	status int
	body   string
}

// scriptedServer answers /v1/sync with a valid body unless script overrides it for
// the n-th request (1-based) to a path, holds /v1/stream open, and counts requests
// per path.
type scriptedServer struct {
	*httptest.Server
	mu     sync.Mutex
	counts map[string]int
	script func(path string, n int) (reply, bool)
}

func newScriptedServer(t *testing.T, script func(path string, n int) (reply, bool)) *scriptedServer {
	t.Helper()
	s := &scriptedServer{counts: map[string]int{}, script: script}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.counts[r.URL.Path]++
		n := s.counts[r.URL.Path]
		s.mu.Unlock()
		if rep, ok := s.script(r.URL.Path, n); ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(rep.status)
			_, _ = io.WriteString(w, rep.body)
			return
		}
		switch r.URL.Path {
		case "/v1/stream":
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/v1/sync":
			_, _ = io.WriteString(w, syncBody(`{"k":{"value":"v","source":"service"}}`, ""))
		case "/v1/flags/evaluate-ab":
			_, _ = io.WriteString(w, `{"results":{"f":true}}`)
		case "/v1/secrets":
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *scriptedServer) count(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[path]
}

// heldClient builds a client on the fake clock whose stream stays quiet.
func heldClient(t *testing.T, srv *scriptedServer, clock *fakeClock) *Client {
	t.Helper()
	c, err := NewClient(t.Context(), Config{
		BaseURL: srv.URL, APIKey: hardeningKey, TTL: time.Second, testNow: clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

const quarantineBodyFmt = `{"error":"quarantined","reason":"brute_force","expires_at":%q}`

func TestClassify_EveryOpEveryStatus(t *testing.T) {
	t.Parallel()
	type row struct {
		status int
		body   string
		ops    []string
		want   error // matched with errors.Is; nil means *APIError
		halt   HaltReason
	}
	all := []string{"sync", "stream", "token-exchange", "evaluate-ab", "SetSecret", "DeleteSecret", "DeleteSecretVersion"}
	service := []string{"sync", "stream", "token-exchange"}
	explicit := []string{"evaluate-ab", "SetSecret", "DeleteSecret", "DeleteSecretVersion"}
	rows := []row{
		{status: 401, body: `{"error":"unauthorized"}`, ops: all, want: ErrUnauthorized, halt: HaltUnauthorized},
		{status: 402, body: `{"error":"payment_required"}`, ops: all, want: ErrBilling, halt: HaltBilling},
		{status: 403, body: `{"error":"environment_disabled"}`, ops: all, want: ErrEnvironmentDisabled, halt: HaltEnvironmentDisabled},
		{status: 403, body: `{"error":"ab_testing add-on not active"}`, ops: []string{"evaluate-ab"}, want: ErrABAddonNotAvailable},
		{status: 403, body: `{"error":"developer_wif_env_not_allowed"}`, ops: all},
		{status: 403, body: `<html>WAF</html>`, ops: all},
		{status: 404, body: `{"error":"not_found"}`, ops: service, want: ErrNotFound, halt: HaltNotFound},
		{status: 404, body: `{"error":"not_found"}`, ops: explicit, want: ErrNotFound},
		{status: 410, body: `{"error":"tenant_deleted"}`, ops: all, want: ErrTenantDeleted, halt: HaltTenantDeleted},
		{status: 423, body: `{"error":"service_locked"}`, ops: all, want: ErrServiceLocked, halt: HaltServiceLocked},
		{status: 429, body: `{"error":"rate_limited"}`, ops: all, want: ErrRateLimited},
		{status: 500, body: `{"error":"internal"}`, ops: all},
	}
	for _, r := range rows {
		for _, op := range r.ops {
			t.Run(fmt.Sprintf("%s/%d/%s", op, r.status, r.body), func(t *testing.T) {
				t.Parallel()
				clock := newFakeClock()
				c := bareClient(clock)
				rec := httptest.NewRecorder()
				rec.WriteHeader(r.status)
				_, _ = rec.WriteString(r.body)
				checkClassified(t, c.classifyResponse(op, rec.Result(), clock.Now()), r.want, r.status)
				if got := c.HaltReason(); got != r.halt {
					t.Fatalf("HaltReason = %q, want %q", got, r.halt)
				}
			})
		}
	}
}

// checkClassified checks err against want (matched with errors.Is), or - with a
// nil want - that it is an *APIError for status and not the add-on error.
func checkClassified(t *testing.T, err, want error, status int) {
	t.Helper()
	if want != nil {
		if !errors.Is(err, want) {
			t.Fatalf("classifyResponse = %v, want %v", err, want)
		}
		return
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != status {
		t.Fatalf("classifyResponse = %#v, want *APIError with status %d", err, status)
	}
	if errors.Is(err, ErrABAddonNotAvailable) {
		t.Fatal("a non-add-on 403 matched ErrABAddonNotAvailable")
	}
}

func TestQuarantine_ClampedToBounds(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		expiresAt string
		want      time.Duration
	}{
		{"9999-12-31T23:59:59Z", 24 * time.Hour},
		{"2000-01-01T00:00:00Z", 5 * time.Second},
	} {
		clock := newFakeClock()
		c := bareClient(clock)
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprintf(rec, quarantineBodyFmt, tt.expiresAt)
		err := c.classifyResponse("sync", rec.Result(), clock.Now())
		var q *QuarantinedError
		if !errors.As(err, &q) {
			t.Fatalf("classifyResponse = %v, want *QuarantinedError", err)
		}
		if got := q.ExpiresAt.Sub(clock.Now()); got != tt.want {
			t.Fatalf("expires_at %s: quarantine lasts %s, want %s", tt.expiresAt, got, tt.want)
		}
		if c.HaltReason() != HaltQuarantined {
			t.Fatalf("HaltReason = %q, want quarantined", c.HaltReason())
		}
	}
}

// A shorter hold learned later must not cut an active longer one short.
func TestHold_LongerHoldIsNotShortened(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	var h holdState
	now := clock.Now()
	h.record(HaltQuarantined, now.Add(24*time.Hour), "brute_force")
	h.record(HaltServiceLocked, now.Add(5*time.Minute), "")
	h.record(HaltQuarantined, now.Add(time.Minute), "brute_force")
	if r, until := h.active(now.Add(10 * time.Minute)); r != HaltQuarantined || !until.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("active = %q until %s, want quarantined until +24h", r, until)
	}
}

func TestHold_SyncSuccessClearsEveryHoldIncludingQuarantine(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	srv := newScriptedServer(t, func(path string, n int) (reply, bool) {
		if path == "/v1/sync" && n == 2 {
			return reply{429, fmt.Sprintf(quarantineBodyFmt, clock.Now().Add(time.Hour).Format(time.RFC3339))}, true
		}
		return reply{}, false
	})
	c := heldClient(t, srv, clock)
	var q *QuarantinedError
	if err := c.Sync(t.Context()); !errors.As(err, &q) {
		t.Fatalf("second sync = %v, want a quarantine", err)
	}
	// Explicit calls are refused during a quarantine, so the hold has to end first.
	clock.Advance(2 * time.Hour)
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := c.HaltReason(); r != HaltNone {
		t.Fatalf("HaltReason after a successful sync = %q", r)
	}
}

func TestHold_ExplicitCallsRefusedDuringQuarantineAndLockdown(t *testing.T) {
	t.Parallel()
	for _, hold := range []reply{
		{429, ""}, // body filled in below, it needs the clock
		{423, `{"error":"service_locked"}`},
	} {
		checkExplicitCallsRefused(t, hold)
	}
}

// checkExplicitCallsRefused learns hold from the second sync, then checks that every
// explicit call returns the hold's typed error without sending a request.
func checkExplicitCallsRefused(t *testing.T, hold reply) {
	t.Helper()
	clock := newFakeClock()
	if hold.status == 429 {
		hold.body = fmt.Sprintf(quarantineBodyFmt, clock.Now().Add(time.Hour).Format(time.RFC3339))
	}
	srv := newScriptedServer(t, func(path string, n int) (reply, bool) {
		if path == "/v1/sync" && n == 2 {
			return hold, true
		}
		return reply{}, false
	})
	c := heldClient(t, srv, clock)
	_ = c.Sync(t.Context())
	before := map[string]int{}
	for _, p := range []string{"/v1/sync", "/v1/flags/evaluate-ab", "/v1/secrets", "/v1/secrets/k"} {
		before[p] = srv.count(p)
	}
	ctx := t.Context()
	calls := map[string]error{
		"Sync":                c.Sync(ctx),
		"SetSecret":           c.SetSecret(ctx, "k", "v"),
		"DeleteSecret":        c.DeleteSecret(ctx, "k"),
		"DeleteSecretVersion": c.DeleteSecretVersion(ctx, "k", 1),
	}
	_, calls["EvaluateAB"] = c.EvaluateAB(ctx, []string{"f"}, "u", nil)
	for name, err := range calls {
		var q *QuarantinedError
		if !errors.As(err, &q) && !errors.Is(err, ErrServiceLocked) {
			t.Errorf("status %d: %s = %v, want the hold's typed error", hold.status, name, err)
		}
	}
	for p, n := range before {
		if srv.count(p) != n {
			t.Errorf("status %d: %s received %d requests during the hold", hold.status, p, srv.count(p)-n)
		}
	}
}

func TestHold_ExplicitCallsSentDuringBillingHalt(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	srv := newScriptedServer(t, func(path string, n int) (reply, bool) {
		if path == "/v1/sync" && n == 2 {
			return reply{402, `{"error":"payment_required"}`}, true
		}
		return reply{}, false
	})
	c := heldClient(t, srv, clock)
	if err := c.Sync(t.Context()); !errors.Is(err, ErrBilling) {
		t.Fatalf("second sync = %v, want ErrBilling", err)
	}
	if _, err := c.EvaluateAB(t.Context(), []string{"f"}, "u", nil); err != nil {
		t.Fatalf("EvaluateAB during a billing hold = %v, want it sent", err)
	}
	if err := c.Sync(t.Context()); err != nil {
		t.Fatalf("explicit Sync during a billing hold = %v, want it sent and succeeding", err)
	}
}

func TestHold_BackgroundRefreshNeverSendsDuringAnyHold(t *testing.T) {
	t.Parallel()
	holds := map[string]func(clock *fakeClock) reply{
		"quarantine": func(c *fakeClock) reply {
			return reply{429, fmt.Sprintf(quarantineBodyFmt, c.Now().Add(time.Hour).Format(time.RFC3339))}
		},
		"lockdown":     func(*fakeClock) reply { return reply{423, `{"error":"service_locked"}`} },
		"env-disabled": func(*fakeClock) reply { return reply{403, `{"error":"environment_disabled"}`} },
		"billing":      func(*fakeClock) reply { return reply{402, `{"error":"payment_required"}`} },
		"unauthorized": func(*fakeClock) reply { return reply{401, `{"error":"unauthorized"}`} },
		"not-found":    func(*fakeClock) reply { return reply{404, `{"error":"not_found"}`} },
		"tenant":       func(*fakeClock) reply { return reply{410, `{"error":"tenant_deleted"}`} },
	}
	for name, mk := range holds {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clock := newFakeClock()
			srv := newScriptedServer(t, func(path string, n int) (reply, bool) {
				if path == "/v1/sync" && n == 2 {
					return mk(clock), true
				}
				return reply{}, false
			})
			c := heldClient(t, srv, clock)
			clock.Advance(2 * time.Second) // past the TTL
			_, _ = c.GetConfig("k")        // background sync #2 learns the hold
			waitFor(t, func() bool { return srv.count("/v1/sync") == 2 && c.HaltReason() != HaltNone })

			clock.Advance(2 * time.Second)
			for range 100 {
				_, _ = c.GetConfig("k")
			}
			time.Sleep(50 * time.Millisecond)
			if n := srv.count("/v1/sync"); n != 2 {
				t.Fatalf("%d background syncs ran during the hold", n-2)
			}
			clock.Advance(25 * time.Hour) // every hold has ended
			_, _ = c.GetConfig("k")
			waitFor(t, func() bool { return srv.count("/v1/sync") == 3 })
		})
	}
}

// A lockdown used to stop the background refresh until an explicit Sync; it is now
// a timed hold that ends with one probe.
func TestLockdown_RecoversAfterProbeHold(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	srv := newScriptedServer(t, func(path string, n int) (reply, bool) {
		if path == "/v1/sync" && n == 2 {
			return reply{423, `{"error":"service_locked"}`}, true
		}
		return reply{}, false
	})
	c := heldClient(t, srv, clock)
	clock.Advance(2 * time.Second)
	_, _ = c.GetConfig("k")
	waitFor(t, func() bool { return c.HaltReason() == HaltServiceLocked })
	clock.Advance(holdDuration + time.Second)
	_, _ = c.GetConfig("k")
	waitFor(t, func() bool { return srv.count("/v1/sync") == 3 && c.HaltReason() == HaltNone })
}

func TestBillingOverdue_LatchedUntilSuccess(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	srv := newScriptedServer(t, func(path string, n int) (reply, bool) {
		if path == "/v1/sync" && n == 2 {
			return reply{402, `{"error":"payment_required"}`}, true
		}
		return reply{}, false
	})
	c := heldClient(t, srv, clock)
	_ = c.Sync(t.Context())
	clock.Advance(holdDuration + time.Minute)
	if !c.BillingOverdue() {
		t.Fatal("BillingOverdue cleared when the retry window ended, before any sync succeeded")
	}
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.BillingOverdue() {
		t.Fatal("BillingOverdue still set after a successful sync")
	}
}

func TestEvaluateAB_BoundedBody(t *testing.T) {
	t.Parallel()
	big := `{"results":{"f":true},"pad":"` + strings.Repeat("x", 2<<20) + `"}`
	srv := newScriptedServer(t, func(path string, _ int) (reply, bool) {
		if path == "/v1/flags/evaluate-ab" {
			return reply{200, big}, true
		}
		return reply{}, false
	})
	c := heldClient(t, srv, newFakeClock())
	if _, err := c.EvaluateAB(t.Context(), []string{"f"}, "u", nil); err == nil {
		t.Fatal("EvaluateAB decoded a body larger than the response bound")
	}
}

func TestEvaluateAB_StatusMapping(t *testing.T) {
	t.Parallel()
	clock := newFakeClock()
	for _, tt := range []struct {
		rep  reply
		want func(error) bool
		halt HaltReason
	}{
		{reply{403, `{"error":"developer_wif_env_not_allowed"}`}, func(e error) bool {
			var a *APIError
			return errors.As(e, &a) && !errors.Is(e, ErrABAddonNotAvailable)
		}, HaltNone},
		{reply{403, ``}, func(e error) bool { return !errors.Is(e, ErrABAddonNotAvailable) }, HaltNone},
		{reply{403, `{"error":"ab_testing add-on not active"}`}, func(e error) bool { return errors.Is(e, ErrABAddonNotAvailable) }, HaltNone},
		{reply{429, `{"error":"rate_limited"}`}, func(e error) bool { return errors.Is(e, ErrRateLimited) }, HaltNone},
		{reply{429, fmt.Sprintf(quarantineBodyFmt, clock.Now().Add(time.Hour).Format(time.RFC3339))}, func(e error) bool {
			var q *QuarantinedError
			return errors.As(e, &q)
		}, HaltQuarantined},
		{reply{402, `{"error":"payment_required"}`}, func(e error) bool { return errors.Is(e, ErrBilling) }, HaltBilling},
	} {
		srv := newScriptedServer(t, func(path string, _ int) (reply, bool) {
			if path == "/v1/flags/evaluate-ab" {
				return tt.rep, true
			}
			return reply{}, false
		})
		c := heldClient(t, srv, clock)
		_, err := c.EvaluateAB(t.Context(), []string{"f"}, "u", nil)
		if !tt.want(err) {
			t.Errorf("%d %s: EvaluateAB = %v", tt.rep.status, tt.rep.body, err)
		}
		if got := c.HaltReason(); got != tt.halt {
			t.Errorf("%d %s: HaltReason = %q, want %q", tt.rep.status, tt.rep.body, got, tt.halt)
		}
	}
}

func TestWrites_KeyAndVersionValidation(t *testing.T) {
	t.Parallel()
	srv := newScriptedServer(t, func(string, int) (reply, bool) { return reply{}, false })
	c := heldClient(t, srv, newFakeClock())
	ctx := t.Context()
	for _, key := range []string{"", ".", "..", "a\nb", "a\x7fb", "a\x00b"} {
		if err := c.SetSecret(ctx, key, "v"); err == nil {
			t.Errorf("SetSecret(%q) accepted it", key)
		}
		if err := c.DeleteSecret(ctx, key); err == nil {
			t.Errorf("DeleteSecret(%q) accepted it", key)
		}
		if err := c.DeleteSecretVersion(ctx, key, 1); err == nil {
			t.Errorf("DeleteSecretVersion(%q, 1) accepted it", key)
		}
	}
	for _, v := range []int{0, -1} {
		if err := c.DeleteSecretVersion(ctx, "k", v); err == nil {
			t.Errorf("DeleteSecretVersion(k, %d) accepted it", v)
		}
	}
	if n := srv.count("/v1/secrets") + srv.count("/v1/secrets/k") + srv.count("/v1") + srv.count("/v1/secrets/"); n != 0 {
		t.Fatalf("%d write requests were sent for invalid input", n)
	}
}

// Every non-2xx branch drains its body, so the next request reuses the connection.
func TestClassify_DrainsBodyForReuse(t *testing.T) {
	t.Parallel()
	for _, status := range []int{401, 402, 403, 404, 410, 423, 429, 500} {
		srv := newScriptedServer(t, func(path string, n int) (reply, bool) {
			if path == "/v1/flags/evaluate-ab" && n == 1 {
				return reply{status, `{"error":"x","pad":"` + strings.Repeat("p", 2000) + `"}`}, true
			}
			return reply{}, false
		})
		c := heldClient(t, srv, newFakeClock())
		c.holds.clearOnSuccess()
		_, _ = c.EvaluateAB(t.Context(), []string{"f"}, "u", nil)
		c.holds.clearOnSuccess()
		var reused bool
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused },
		})
		if _, err := c.EvaluateAB(ctx, []string{"f"}, "u", nil); err != nil {
			t.Fatalf("status %d: second EvaluateAB = %v", status, err)
		}
		if !reused {
			t.Errorf("status %d: the connection was not reused after the error response", status)
		}
	}
}
