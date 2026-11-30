package nexus

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// fakeBackend is an in-memory Nexus behind an http.RoundTripper: no sockets, so
// every wait inside a synctest bubble is durably blocking and the bubble's clock
// decides all timing.
type fakeBackend struct {
	mu       sync.Mutex
	syncs    int
	connects []time.Time
	closed   []time.Time // when each stream request's context ended
	syncFn   func(n int) (status int, body string, delay time.Duration)
	streamFn func(n int, ctx context.Context, w *io.PipeWriter) (status int, body string)
}

func (f *fakeBackend) RoundTrip(r *http.Request) (*http.Response, error) {
	switch r.URL.Path {
	case "/v1/sync":
		f.mu.Lock()
		f.syncs++
		n := f.syncs
		f.mu.Unlock()
		status, body, delay := http.StatusOK, syncBody(`{"k":{"value":"v","source":"service"}}`, ""), time.Duration(0)
		if f.syncFn != nil {
			if s, b, d := f.syncFn(n); s != 0 {
				status, body, delay = s, b, d
			}
		}
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		return textResponse(status, body), nil
	case "/v1/stream":
		f.mu.Lock()
		f.connects = append(f.connects, time.Now())
		n := len(f.connects)
		f.mu.Unlock()
		pr, pw := io.Pipe()
		ctx := r.Context()
		go func() {
			<-ctx.Done()
			f.mu.Lock()
			f.closed = append(f.closed, time.Now())
			f.mu.Unlock()
			_ = pw.CloseWithError(ctx.Err())
		}()
		status, body := http.StatusOK, ""
		if f.streamFn != nil {
			status, body = f.streamFn(n, ctx, pw)
		}
		if status == 0 { // the script blocked until the request ended
			return nil, ctx.Err()
		}
		if status != http.StatusOK {
			_ = pw.Close()
			return textResponse(status, body), nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: pr, Request: r}, nil
	}
	return textResponse(http.StatusNotFound, `{"error":"not_found"}`), nil
}

func textResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func (f *fakeBackend) connectCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.connects)
}

func (f *fakeBackend) syncCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncs
}

// recordingObserver records every stream lifecycle callback.
type recordingObserver struct {
	mu         sync.Mutex
	connected  int
	fallbacks  []string
	reconnects int
	disconnect []error
}

func (o *recordingObserver) OnConnected() { o.mu.Lock(); o.connected++; o.mu.Unlock() }
func (o *recordingObserver) OnDisconnected(err error) {
	o.mu.Lock()
	o.disconnect = append(o.disconnect, err)
	o.mu.Unlock()
}
func (o *recordingObserver) OnEvent(string) {}
func (o *recordingObserver) OnReconnectAttempt(int) {
	o.mu.Lock()
	o.reconnects++
	o.mu.Unlock()
}
func (o *recordingObserver) OnFallback(r string) {
	o.mu.Lock()
	o.fallbacks = append(o.fallbacks, r)
	o.mu.Unlock()
}
func (o *recordingObserver) OnQuarantined(string, time.Time) {}

func (o *recordingObserver) snapshot() (connected int, fallbacks []string, reconnects int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.connected, append([]string(nil), o.fallbacks...), o.reconnects
}

// holdOpen keeps a 200 stream open until the request ends.
func holdOpen(ctx context.Context) (int, string) {
	return http.StatusOK, ""
}

// newBubbleClient builds a client on the fake backend. It must be called, and the
// client closed, inside the synctest bubble.
func newBubbleClient(t *testing.T, fb *fakeBackend, obs StreamObserver, idle time.Duration) *Client {
	t.Helper()
	c, err := NewClient(context.Background(), Config{
		BaseURL: "https://svc.westyx.dev", APIKey: hardeningKey,
		HTTPClient: &http.Client{Transport: fb}, Observer: obs, StreamIdleTimeout: idle,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStream_StatusHolds(t *testing.T) {
	for _, tt := range []struct {
		status   int
		body     string
		halt     HaltReason
		fallback string
	}{
		{401, `{"error":"unauthorized"}`, HaltUnauthorized, FallbackReasonHalted},
		{404, `{"error":"not_found"}`, HaltNotFound, FallbackReasonHalted},
		{410, `{"error":"tenant_deleted"}`, HaltTenantDeleted, FallbackReasonHalted},
		{402, `{"error":"payment_required"}`, HaltBilling, FallbackReasonBilling},
		{403, `{"error":"environment_disabled"}`, HaltEnvironmentDisabled, FallbackReasonEnvironmentDisabled},
		{423, `{"error":"service_locked"}`, HaltServiceLocked, FallbackReasonServiceLocked},
	} {
		t.Run(fmt.Sprint(tt.status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkStreamStatusHold(t, tt.status, tt.body, tt.halt, tt.fallback) })
		})
	}
}

// checkStreamStatusHold answers the first stream connect with status and body and
// checks the hold it records, the fallback reported, and that the stream connects
// again only once the hold has ended. It runs inside a synctest bubble.
func checkStreamStatusHold(t *testing.T, status int, body string, halt HaltReason, fallback string) {
	t.Helper()
	fb := &fakeBackend{streamFn: func(n int, ctx context.Context, _ *io.PipeWriter) (int, string) {
		if n == 1 {
			return status, body
		}
		return holdOpen(ctx)
	}}
	obs := &recordingObserver{}
	c := newBubbleClient(t, fb, obs, -1)
	defer c.Close()
	synctest.Wait()
	if got := c.HaltReason(); got != halt {
		t.Fatalf("HaltReason = %q, want %q", got, halt)
	}
	if _, fallbacks, _ := obs.snapshot(); len(fallbacks) != 1 || fallbacks[0] != fallback {
		t.Fatalf("OnFallback = %v, want [%s]", fallbacks, fallback)
	}
	time.Sleep(holdDuration - time.Second)
	synctest.Wait()
	if n := fb.connectCount(); n != 1 {
		t.Fatalf("%d stream connects during the hold", n)
	}
	time.Sleep(2 * time.Second)
	synctest.Wait()
	if n := fb.connectCount(); n != 2 || !c.StreamConnected() {
		t.Fatalf("after the hold: %d connects, connected=%v; want a reconnect", n, c.StreamConnected())
	}
}

// A connection that drops right after it comes up must back off like any other
// failure: a 200 resets nothing until the stream has stayed up a while.
func TestStream_FlappingConnectionBacksOff(t *testing.T) {
	for name, line := range map[string]string{
		"eof after resync": "event: resync\n\n",
		"overlong line":    strings.Repeat("x", 70<<10) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fb := &fakeBackend{streamFn: func(_ int, _ context.Context, w *io.PipeWriter) (int, string) {
					go func() { _, _ = io.WriteString(w, line); _ = w.Close() }()
					return http.StatusOK, ""
				}}
				c := newBubbleClient(t, fb, nil, -1)
				defer c.Close()
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				if n := fb.connectCount(); n > 12 {
					t.Fatalf("%d connects in 10 minutes of a flapping stream", n)
				}
				fb.mu.Lock()
				gaps := map[time.Duration]bool{}
				for i := 1; i < len(fb.connects) && i < 4; i++ {
					gaps[fb.connects[i].Sub(fb.connects[i-1])] = true
				}
				fb.mu.Unlock()
				if len(gaps) < 2 {
					t.Fatalf("reconnect gaps %v carry no jitter", gaps)
				}
			})
		})
	}
}

// The header deadline holds on a consumer's transport too, which the SDK cannot
// configure.
func TestStream_HeaderDeadlineOnConsumerTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fb := &fakeBackend{streamFn: func(n int, ctx context.Context, _ *io.PipeWriter) (int, string) {
			if n == 1 {
				<-ctx.Done() // never answers
				return 0, ""
			}
			return holdOpen(ctx)
		}}
		c := newBubbleClient(t, fb, nil, -1)
		defer c.Close()
		time.Sleep(streamHeaderTimeout + 2*time.Second)
		synctest.Wait()
		fb.mu.Lock()
		defer fb.mu.Unlock()
		if len(fb.connects) != 2 {
			t.Fatalf("%d connects, want the stalled one abandoned and one retry", len(fb.connects))
		}
		if gap := fb.connects[1].Sub(fb.connects[0]); gap < streamHeaderTimeout || gap > streamHeaderTimeout+2*time.Second {
			t.Fatalf("the retry came %s after the stalled connect, want just over %s", gap, streamHeaderTimeout)
		}
	})
}

func TestStreamWorker_BurstCoalesces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fb := &fakeBackend{
			syncFn: func(n int) (int, string, time.Duration) {
				if n > 1 {
					return http.StatusOK, syncBody("", ""), time.Second
				}
				return 0, "", 0
			},
			streamFn: func(n int, _ context.Context, w *io.PipeWriter) (int, string) {
				if n == 1 {
					go func() { _, _ = io.WriteString(w, strings.Repeat("event: config.updated\n\n", 50)) }()
				}
				return http.StatusOK, ""
			},
		}
		c := newBubbleClient(t, fb, nil, -1)
		defer c.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		if n := fb.syncCount() - 1; n < 1 || n > 2 {
			t.Fatalf("a burst of 50 events caused %d syncs, want 1 or 2", n)
		}
	})
}

func TestStreamWorker_ReaderKeepsReadingDuringSlowSync(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fb := &fakeBackend{
			syncFn: func(n int) (int, string, time.Duration) {
				if n == 2 {
					return http.StatusOK, syncBody("", ""), 120 * time.Second
				}
				return 0, "", 0
			},
			streamFn: func(n int, ctx context.Context, w *io.PipeWriter) (int, string) {
				go func() {
					_, _ = io.WriteString(w, "event: config.updated\n\n")
					for {
						select {
						case <-ctx.Done():
							return
						case <-time.After(30 * time.Second):
							_, _ = io.WriteString(w, ": ping\n\n")
						}
					}
				}()
				return http.StatusOK, ""
			},
		}
		c := newBubbleClient(t, fb, nil, 0) // the 90 s default idle deadline
		defer c.Close()
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if n := fb.connectCount(); n != 1 {
			t.Fatalf("%d connects: the idle deadline fired while a slow sync ran", n)
		}
	})
}

func TestStreamWorker_HoldLearnedBySyncClosesStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fb := &fakeBackend{
			syncFn: func(n int) (int, string, time.Duration) {
				if n == 2 {
					return http.StatusLocked, `{"error":"service_locked"}`, 0
				}
				return 0, "", 0
			},
			streamFn: func(n int, ctx context.Context, w *io.PipeWriter) (int, string) {
				if n == 1 {
					go func() { _, _ = io.WriteString(w, "event: config.updated\n\n") }()
				}
				return holdOpen(ctx)
			},
		}
		obs := &recordingObserver{}
		c := newBubbleClient(t, fb, obs, -1)
		defer c.Close()
		time.Sleep(time.Second)
		synctest.Wait()
		if c.StreamConnected() || c.HaltReason() != HaltServiceLocked {
			t.Fatalf("connected=%v halt=%q: the lockdown learned by the sync did not close the stream", c.StreamConnected(), c.HaltReason())
		}
		time.Sleep(holdDuration - 2*time.Second)
		synctest.Wait()
		if n := fb.connectCount(); n != 1 {
			t.Fatalf("%d connects during the lockdown", n)
		}
		if _, _, reconnects := obs.snapshot(); reconnects != 0 {
			t.Fatalf("a hold-induced close counted %d transport failures", reconnects)
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if n := fb.connectCount(); n != 2 {
			t.Fatalf("%d connects after the hold, want 2", n)
		}
	})
}

func TestStream_HoldLearnedElsewhereStopsReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fb := &fakeBackend{
			syncFn: func(n int) (int, string, time.Duration) {
				if n == 2 {
					return http.StatusTooManyRequests, fmt.Sprintf(quarantineBodyFmt, time.Now().Add(time.Hour).Format(time.RFC3339)), 0
				}
				return 0, "", 0
			},
			streamFn: func(n int, ctx context.Context, _ *io.PipeWriter) (int, string) {
				if n == 1 {
					return http.StatusInternalServerError, `{"error":"internal"}`
				}
				return holdOpen(ctx)
			},
		}
		c := newBubbleClient(t, fb, nil, -1)
		defer c.Close()
		synctest.Wait()
		_ = c.Sync(context.Background()) // learns the quarantine before the reconnect backoff ends
		time.Sleep(30 * time.Minute)
		synctest.Wait()
		if n := fb.connectCount(); n != 1 {
			t.Fatalf("%d stream connects during a quarantine learned by a sync", n)
		}
	})
}

// A restart the client asks for itself is not a failure: it reconnects at once.
func TestStream_InternalCancelIsNotATransportError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fb := &fakeBackend{streamFn: func(_ int, ctx context.Context, _ *io.PipeWriter) (int, string) { return holdOpen(ctx) }}
		obs := &recordingObserver{}
		c := newBubbleClient(t, fb, obs, -1)
		defer c.Close()
		synctest.Wait()
		c.restartStream()
		synctest.Wait()
		if n := fb.connectCount(); n != 2 {
			t.Fatalf("%d connects after a restart, want an immediate second one", n)
		}
		if _, fallbacks, reconnects := obs.snapshot(); reconnects != 0 || len(fallbacks) != 0 {
			t.Fatalf("a restart counted as a failure: reconnects=%d fallbacks=%v", reconnects, fallbacks)
		}
	})
}

// The header deadline firing at the instant the 200 arrives never leaves a stream
// that reads on a cancelled context.
func TestStream_HeaderTimerRacingHealthyResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fb := &fakeBackend{streamFn: func(n int, ctx context.Context, _ *io.PipeWriter) (int, string) {
			if n == 1 {
				time.Sleep(streamHeaderTimeout)
			}
			return holdOpen(ctx)
		}}
		c := newBubbleClient(t, fb, nil, -1)
		defer c.Close()
		time.Sleep(streamHeaderTimeout + 5*time.Second)
		synctest.Wait()
		n := fb.connectCount()
		if !c.StreamConnected() || n > 2 {
			t.Fatalf("connected=%v after %d connects; want a live stream on the first or second", c.StreamConnected(), n)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if fb.connectCount() != n {
			t.Fatal("the stream that came up was torn down afterwards")
		}
	})
}
