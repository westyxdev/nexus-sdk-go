package nexus

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const lockedBody = `{"error":"service_locked"}`

func TestAPIError_ServiceLocked_IsItsOwnSentinel(t *testing.T) {
	t.Parallel()
	srv := newStatusServer(t, http.StatusLocked, lockedBody)
	srv.refuse.Store(true)

	c := &Client{
		httpClient: srv.Client(),
		syncURL:    srv.URL + syncPath,
		apiKey:     "wxs_test",
		log:        discardLogger(),
	}

	err := c.Sync(context.Background())
	if !errors.Is(err, ErrServiceLocked) {
		t.Fatalf("errors.Is(err, ErrServiceLocked) = false: %v", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusLocked || apiErr.Code != "service_locked" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
}

func TestAPIError_ServiceLocked_Other423IsPlainAPIError(t *testing.T) {
	t.Parallel()
	srv := newStatusServer(t, http.StatusLocked, `{"error":"other_lock"}`)
	srv.refuse.Store(true)

	c := &Client{
		httpClient: srv.Client(),
		syncURL:    srv.URL + syncPath,
		apiKey:     "wxs_test",
		log:        discardLogger(),
	}

	err := c.Sync(context.Background())
	if errors.Is(err, ErrServiceLocked) {
		t.Fatal("only 423 service_locked should match ErrServiceLocked")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusLocked || apiErr.Code != "other_lock" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
}

// A lockdown holds the stream instead of ending it: no reconnect while the hold
// lasts, one when it ends, with no explicit Sync needed.
func TestServiceLocked_StreamHoldsInsteadOfExiting(t *testing.T) {
	t.Parallel()
	var streamCalls atomic.Int32
	var reasons []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == streamPath {
			if streamCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusLocked)
				_, _ = w.Write([]byte(lockedBody))
				return
			}
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(syncBody(`{"greeting":{"value":"hi","source":"service"}}`, "")))
	}))
	defer srv.Close()

	c := &Client{
		httpClient:      srv.Client(),
		streamClient:    srv.Client(),
		syncURL:         srv.URL + syncPath,
		streamURL:       srv.URL + streamPath,
		apiKey:          "wxs_test",
		log:             discardLogger(),
		streamLog:       discardLogger(),
		wifLog:          discardLogger(),
		pollingSchedule: []time.Duration{10 * time.Millisecond},
		observer:        recordingFallback{&reasons},
		holdInterval:    300 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.runStream(ctx)
	}()
	defer func() { cancel(); <-done; c.bgWG.Wait() }()

	time.Sleep(150 * time.Millisecond)
	if got := streamCalls.Load(); got != 1 {
		t.Fatalf("stream calls during the lockdown = %d, want 1", got)
	}
	select {
	case <-done:
		t.Fatal("the stream loop exited on 423 instead of holding")
	default:
	}
	deadline := time.Now().Add(3 * time.Second)
	for streamCalls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := streamCalls.Load(); got != 2 {
		t.Fatalf("stream calls after the hold = %d, want 2", got)
	}
	if len(reasons) != 1 || reasons[0] != FallbackReasonServiceLocked {
		t.Fatalf("fallbacks = %v, want [%s]", reasons, FallbackReasonServiceLocked)
	}
}
