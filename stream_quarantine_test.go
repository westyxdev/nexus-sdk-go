package nexus_test

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

// TestStream_Quarantined_CallsOnQuarantined asserts that when the SSE stream
// endpoint returns 429 with a quarantine body, OnQuarantined is called with the
// correct reason and expiresAt, and OnFallback is NOT called.
func TestStream_Quarantined_CallsOnQuarantined(t *testing.T) {
	t.Parallel()
	expiresAt := time.Now().Add(30 * time.Second).UTC().Truncate(time.Second)
	expiresAtStr := expiresAt.Format(time.RFC3339)

	var streamAttempts int32

	srv := streamMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&streamAttempts, 1)
		if n == 1 {
			// First connect: respond with 429 + quarantine body.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprintf(w, `{"error":"quarantined","reason":"abuse","expires_at":%q}`, expiresAtStr)
			return
		}
		// Subsequent connects: hold open so RunStream can reconnect cleanly.
		sseStreamHandler().ServeHTTP(w, r)
	})
	defer srv.Close()

	rec := &recordingObserver{}

	ctx := t.Context()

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

	// Give the SDK time to handle the 429 quarantine response.
	time.Sleep(200 * time.Millisecond)

	// OnQuarantined MUST have been called exactly once with the correct data.
	quarantines := rec.snapQuarantines()
	if len(quarantines) != 1 {
		t.Fatalf("expected exactly 1 OnQuarantined call, got %d", len(quarantines))
	}
	if quarantines[0].reason != "abuse" {
		t.Errorf("expected reason=%q, got %q", "abuse", quarantines[0].reason)
	}
	if !quarantines[0].expiresAt.Equal(expiresAt) {
		t.Errorf("expected expiresAt=%s, got %s", expiresAt, quarantines[0].expiresAt)
	}

	// OnFallback MUST NOT have been called - quarantine is not a fallback event.
	_, _, _, reconnects, fallbacks := rec.snap()
	if len(fallbacks) != 0 {
		t.Errorf("expected no OnFallback calls on quarantine, got %v", fallbacks)
	}

	// Failure counter MUST NOT have been incremented - quarantine is a cooperative
	// hold, not a transport error, so it must not consume a reconnect strike.
	if len(reconnects) != 0 {
		t.Errorf("failure counter must not be incremented on quarantine, got reconnect attempts: %v", reconnects)
	}
}
