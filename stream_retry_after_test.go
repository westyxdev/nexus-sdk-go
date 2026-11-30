package nexus_test

import (
	"context"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

// TestStream_RateLimited_WithRetryAfter_Reconnects asserts that on a 429 with
// a parseable Retry-After header the SDK sleeps the indicated duration
// (clamped to >= 5s) and reconnects, instead of falling back to TTL polling.
func TestStream_RateLimited_WithRetryAfter_Reconnects(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping ~5s real-time reconnect test in short mode")
	}

	var attempts int32

	srv := streamMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n == 1 {
			// First connect: respond with 429 + Retry-After: 5 (the minimum
			// after clamp). The SDK MUST honour it and reconnect.
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		// Second connect: send a single resync event and close cleanly.
		sseStreamHandler("config.updated").ServeHTTP(w, r)
	})
	defer srv.Close()

	rec := &recordingObserver{}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	start := time.Now()

	client, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		HTTPClient: srv.Client(),
		Observer:   rec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close() //nolint:errcheck

	// Wait long enough for the 429 → 5s sleep → second connect to land.
	deadline := time.After(8 * time.Second)
loop:
	for atomic.LoadInt32(&attempts) < 2 {
		select {
		case <-deadline:
			break loop
		case <-time.After(100 * time.Millisecond):
		}
	}

	if got := atomic.LoadInt32(&attempts); got < 2 {
		t.Fatalf("expected at least 2 stream attempts (429 + reconnect), got %d", got)
	}

	elapsed := time.Since(start)
	if elapsed < 5*time.Second {
		t.Errorf("second connect fired too soon after the 429: %s (want >= 5s)", elapsed)
	}

	connected, _, _, _, fallbacks := rec.snap()
	if len(fallbacks) != 1 || fallbacks[0] != nexus.FallbackReasonRateLimited {
		t.Errorf("expected exactly one OnFallback(rate-limited), got %v", fallbacks)
	}
	if connected < 1 {
		t.Errorf("expected OnConnected to fire after the reconnect, got %d", connected)
	}
}

// TestStream_RateLimited_WithoutRetryAfter_FallsBackToTTL asserts the legacy
// terminate-on-429 behaviour is preserved when the server returns 429 with
// no Retry-After header: OnFallback fires once, no reconnect attempt is made.
func TestStream_RateLimited_WithoutRetryAfter_FallsBackToTTL(t *testing.T) {
	t.Parallel()
	var attempts int32

	srv := streamMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusTooManyRequests)
		// No Retry-After header - the SDK must not retry.
	})
	defer srv.Close()

	rec := &recordingObserver{}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		HTTPClient: srv.Client(),
		Observer:   rec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close() //nolint:errcheck

	// Give the SDK time to handle the 429 and exit the reconnect loop.
	time.Sleep(200 * time.Millisecond)

	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Errorf("expected exactly 1 stream attempt (no reconnect without Retry-After), got %d", got)
	}

	_, _, _, _, fallbacks := rec.snap()
	if len(fallbacks) != 1 || fallbacks[0] != nexus.FallbackReasonRateLimited {
		t.Errorf("expected exactly one OnFallback(rate-limited), got %v", fallbacks)
	}
}

// TestStream_RateLimited_RetryAfterClamped asserts that an extreme Retry-After
// is clamped to the [5s, 5min] window. Uses a hostile 1-second header and
// verifies the SDK still waited at least 5 seconds.
func TestStream_RateLimited_RetryAfterClamped(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping clamp test (>=5s wall-time) in short mode")
	}

	var (
		attempts    int32
		firstSeenNs atomic.Int64 // time.Now().UnixNano() of attempt #1
		secondAtNs  atomic.Int64 // time.Now().UnixNano() of attempt #2
	)

	srv := streamMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		switch n {
		case 1:
			firstSeenNs.Store(time.Now().UnixNano())
			w.Header().Set("Retry-After", strconv.Itoa(1)) // hostile: ask for 1s
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			secondAtNs.Store(time.Now().UnixNano())
			sseStreamHandler("config.updated").ServeHTTP(w, r)
		default:
			sseStreamHandler().ServeHTTP(w, r)
		}
	})
	defer srv.Close()

	rec := &recordingObserver{}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	client, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		HTTPClient: srv.Client(),
		Observer:   rec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close() //nolint:errcheck

	// Wait for the second connect to land.
	deadline := time.After(8 * time.Second)
	for atomic.LoadInt32(&attempts) < 2 {
		select {
		case <-deadline:
			t.Fatalf("second connect did not land within deadline (attempts=%d)", atomic.LoadInt32(&attempts))
		case <-time.After(100 * time.Millisecond):
		}
	}

	gap := time.Duration(secondAtNs.Load() - firstSeenNs.Load())
	if gap < 5*time.Second {
		t.Errorf("clamp not honoured: gap between attempts was %s (want >= 5s)", gap)
	}
}
