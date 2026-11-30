package nexus

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestRunStream_ReconnectsAfterMaxErrors: after MAX transport errors the SDK
// sleeps the first polling schedule interval then reconnects SSE.
func TestRunStream_ReconnectsAfterMaxErrors(t *testing.T) {
	t.Parallel()
	connectCount := atomic.Int32{}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"synced_at":"2026-01-01T00:00:00Z","key_type":"sk","configs":{},"secrets":{},"flags":{}}`))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		n := connectCount.Add(1)
		if n <= 3 {
			// First 3: instant transport error
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		// 4th: success - open SSE stream briefly
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(50 * time.Millisecond)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := Config{
		BaseURL: srv.URL,
		APIKey:  "wxs_testkey000000000000000000000000000000000000000000000000000",
		// A zero-length reconnect schedule so the test does not wait out the
		// production one-minute floor. Package-private, per-client.
		testPollingSchedule: []time.Duration{0},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c, err := NewClient(ctx, cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	// Registered after the server, so it runs first: a client left open keeps
	// reconnecting after the test and leaks into every later goroutine check.
	t.Cleanup(func() { _ = c.Close() })

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if connectCount.Load() >= 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if connectCount.Load() < 4 {
		t.Errorf("expected at least 4 stream connects (3 errors + 1 reconnect); got %d", connectCount.Load())
	}
}

// TestResolvePollingSchedule: the schedule is validated once, at construction.
func TestResolvePollingSchedule(t *testing.T) {
	t.Parallel()
	def, err := resolvePollingSchedule(nil)
	if err != nil {
		t.Fatalf("nil should select the default: %v", err)
	}
	if len(def) != 5 || def[0] != 5*time.Minute || def[4] != 60*time.Minute {
		t.Errorf("default schedule wrong: %v", def)
	}

	fixed, err := resolvePollingSchedule([]int{10})
	if err != nil || len(fixed) != 1 || fixed[0] != 10*time.Minute {
		t.Errorf("fixed schedule wrong: %v (%v)", fixed, err)
	}

	custom, err := resolvePollingSchedule([]int{1, 2, 5})
	if err != nil || len(custom) != 3 || custom[2] != 5*time.Minute {
		t.Errorf("custom schedule wrong: %v (%v)", custom, err)
	}

	// Out-of-range entries are rejected rather than clamped. Clamping made a
	// nonsense schedule look accepted, and the difference only showed up minutes
	// into a fallback; naming the offending entry and its index reports it where
	// it was written.
	for _, tc := range []struct {
		name string
		in   []int
	}{
		{"zero", []int{0}},
		{"negative", []int{-5}},
		{"over the 1440-minute cap", []int{9999}},
		{"one bad entry among good ones", []int{5, 0, 20}},
		{"non-nil but empty", []int{}},
	} {
		if _, err := resolvePollingSchedule(tc.in); err == nil {
			t.Errorf("%s (%v) should be rejected", tc.name, tc.in)
		}
	}

	// The message has to name the value, or a mistake in a long schedule is a
	// hunt rather than a fix.
	_, err = resolvePollingSchedule([]int{5, 9999, 20})
	if err == nil || !strings.Contains(err.Error(), "9999") || !strings.Contains(err.Error(), "[1]") {
		t.Errorf("error should name the offending entry and its index, got: %v", err)
	}
}

// TestPollingScheduleAt: caps at last element.
func TestPollingScheduleAt(t *testing.T) {
	t.Parallel()
	s := []time.Duration{1 * time.Minute, 2 * time.Minute}
	if got := pollingScheduleAt(s, 0); got != time.Minute {
		t.Errorf("attempt 0: want 1min, got %v", got)
	}
	if got := pollingScheduleAt(s, 5); got != 2*time.Minute {
		t.Errorf("attempt 5 (capped): want 2min, got %v", got)
	}
}
