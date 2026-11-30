package nexus_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

// Ensure recordingObserver satisfies the interface at compile time.
var _ nexus.StreamObserver = (*recordingObserver)(nil)

// ── Recording observer + helpers ─────────────────────────────────────────────

// recordingObserver implements nexus.StreamObserver and stores every call into
// concurrent-safe slices for later assertion.
type recordingObserver struct {
	mu          sync.Mutex
	connected   int
	events      []string
	disconnects []error
	reconnects  []int
	fallbacks   []string
	quarantines []quarantineRecord
}

type quarantineRecord struct {
	reason    string
	expiresAt time.Time
}

func (r *recordingObserver) OnConnected() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.connected++
}

func (r *recordingObserver) OnDisconnected(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.disconnects = append(r.disconnects, err)
}

func (r *recordingObserver) OnEvent(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, name)
}

func (r *recordingObserver) OnReconnectAttempt(attempt int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reconnects = append(r.reconnects, attempt)
}

func (r *recordingObserver) OnFallback(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fallbacks = append(r.fallbacks, reason)
}

func (r *recordingObserver) OnQuarantined(reason string, expiresAt time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.quarantines = append(r.quarantines, quarantineRecord{reason: reason, expiresAt: expiresAt})
}

func (r *recordingObserver) snap() (connected int, events []string, disconnects []error, reconnects []int, fallbacks []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.connected,
		append([]string(nil), r.events...),
		append([]error(nil), r.disconnects...),
		append([]int(nil), r.reconnects...),
		append([]string(nil), r.fallbacks...)
}

func (r *recordingObserver) snapQuarantines() []quarantineRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]quarantineRecord, len(r.quarantines))
	copy(out, r.quarantines)
	return out
}

// ── Mock server with a programmable /stream endpoint ─────────────────────────

// streamMockServer combines the standard /v1/sync handler with a
// configurable /v1/stream handler so observer tests can exercise the SSE
// state machine without contortions.
func streamMockServer(t *testing.T, streamHandler http.HandlerFunc) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"nexus-etag-v1"`)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(skPayload)
	})
	mux.HandleFunc("/v1/stream", streamHandler)

	return httptest.NewServer(mux)
}

// sseStreamHandler returns a handler that streams the supplied event names
// (each as a synthetic `event: <name>\ndata: {}\n\n` block) then blocks on
// the request context. This mirrors the way the real Nexus stream stays
// open until the connection ends.
func sseStreamHandler(events ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		if ok {
			flusher.Flush()
		}
		for _, name := range events {
			_, _ = fmt.Fprintf(w, "event: %s\ndata: {}\n\n", name)
			if ok {
				flusher.Flush()
			}
		}
		// Hold the connection open until the client disconnects so RunStream
		// keeps reading rather than treating EOF as a transport error.
		<-r.Context().Done()
	}
}

// ── 1. Default observer is a no-op ───────────────────────────────────────────

func TestObserver_DefaultIsNoop(t *testing.T) {
	t.Parallel()
	srv := streamMockServer(t, sseStreamHandler())
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Construct a client without setting Observer - the SDK installs
	// NoopStreamObserver internally. RunStream is launched by NewClient and
	// will invoke observer hooks; nothing should crash.
	client, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient (no observer) failed: %v", err)
	}
	defer client.Close() //nolint:errcheck

	// Give RunStream time to connect - if any nil deref existed it would
	// panic the goroutine, which would surface as a test failure via the
	// goroutine's recover-less nature.
	time.Sleep(50 * time.Millisecond)
	_ = client
}

// ── 2. OnConnected fires once per successful connect ─────────────────────────

func TestObserver_OnConnected_FiresOncePerConnect(t *testing.T) {
	t.Parallel()
	srv := streamMockServer(t, sseStreamHandler())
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
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close() //nolint:errcheck

	// Wait for the connect handshake to complete inside RunStream.
	time.Sleep(100 * time.Millisecond)

	connected, _, _, _, _ := rec.snap()
	if connected != 1 {
		t.Errorf("expected exactly 1 OnConnected call, got %d", connected)
	}
}

// ── 3. OnEvent fires per whitelisted event ───────────────────────────────────

func TestObserver_OnEvent_FiltersUnknownNames(t *testing.T) {
	t.Parallel()
	srv := streamMockServer(t,
		sseStreamHandler("config.updated", "config.updated", "bogus"),
	)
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

	// Wait for the SSE events to be parsed.
	time.Sleep(150 * time.Millisecond)

	_, events, _, _, _ := rec.snap()
	if len(events) != 2 {
		t.Fatalf("expected exactly 2 OnEvent calls (the whitelisted ones), got %d: %v", len(events), events)
	}
	for _, name := range events {
		if name != "config.updated" {
			t.Errorf("unexpected event name %q (expected config.updated)", name)
		}
	}
}

// ── 4. OnDisconnected carries the error ──────────────────────────────────────

func TestObserver_OnDisconnected_NilOnClose(t *testing.T) {
	t.Parallel()
	srv := streamMockServer(t, sseStreamHandler())
	defer srv.Close()

	rec := &recordingObserver{}

	client, err := nexus.NewClient(context.Background(), nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		HTTPClient: srv.Client(),
		Observer:   rec,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Let the stream connect, then close - clean shutdown.
	time.Sleep(80 * time.Millisecond)
	_ = client.Close()
	time.Sleep(80 * time.Millisecond)

	_, _, disconnects, _, _ := rec.snap()
	if len(disconnects) != 1 {
		t.Fatalf("expected 1 OnDisconnected, got %d", len(disconnects))
	}
	if disconnects[0] != nil {
		t.Errorf("expected nil error on a clean close, got %v", disconnects[0])
	}
}

// TestStream_SurvivesNewClientContextCancellation pins the lifetime rule: the
// context handed to NewClient bounds construction, not the client.
func TestStream_SurvivesNewClientContextCancellation(t *testing.T) {
	t.Parallel()
	srv := streamMockServer(t, sseStreamHandler())
	defer srv.Close()

	rec := &recordingObserver{}

	ctx, cancel := context.WithCancel(context.Background())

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

	// Wait for the stream to come up, then cancel the construction context.
	time.Sleep(80 * time.Millisecond)
	if !client.StreamConnected() {
		t.Fatal("stream did not connect")
	}
	cancel()
	time.Sleep(150 * time.Millisecond)

	if !client.StreamConnected() {
		t.Error("the stream stopped when the NewClient context was cancelled - it must outlive it")
	}
	_, _, disconnects, _, _ := rec.snap()
	if len(disconnects) != 0 {
		t.Errorf("expected no disconnect from cancelling the construction context, got %d: %v", len(disconnects), disconnects)
	}
}

func TestObserver_OnDisconnected_NonNilOnTransportFailure(t *testing.T) {
	t.Parallel()
	// Use an httptest.Server we close to simulate transport failure.
	stopStream := make(chan struct{})
	streamHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		select {
		case <-stopStream:
		case <-r.Context().Done():
		}
	}

	srv := streamMockServer(t, streamHandler)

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

	// Wait for the stream to be connected, then forcibly close the server -
	// this terminates the in-flight stream with a transport error.
	time.Sleep(80 * time.Millisecond)
	close(stopStream)
	srv.Close()
	time.Sleep(150 * time.Millisecond)

	_, _, disconnects, _, _ := rec.snap()
	if len(disconnects) == 0 {
		t.Fatal("expected at least one OnDisconnected call")
	}
	// At least one disconnect must carry a non-nil error (the transport failure).
	hasErr := false
	for _, d := range disconnects {
		if d != nil {
			hasErr = true
			break
		}
	}
	if !hasErr {
		t.Errorf("expected at least one OnDisconnected with a non-nil error, got %v", disconnects)
	}
}

// ── 5. OnFallback reason is correct ──────────────────────────────────────────

func TestObserver_OnFallback_RateLimited(t *testing.T) {
	t.Parallel()
	srv := streamMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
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

	// Wait for the 429 to be handled and OnFallback fired.
	time.Sleep(100 * time.Millisecond)

	_, _, _, _, fallbacks := rec.snap()
	if len(fallbacks) != 1 || fallbacks[0] != nexus.FallbackReasonRateLimited {
		t.Errorf("expected exactly one OnFallback(rate-limited), got %v", fallbacks)
	}
}

func TestObserver_OnFallback_MaxErrors(t *testing.T) {
	t.Parallel()
	// Always return 500 so RunStream sees a transport-level error each attempt.
	srv := streamMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	defer srv.Close()

	rec := &recordingObserver{}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Override the default 1s/2s/4s backoff path by failing fast - we need
	// 3 reconnect attempts to land within the test budget. The default
	// schedule gives 1s + 2s + 4s = 7s of waits. Use a context that's
	// generous enough but also bounded.
	deadline, deadlineCancel := context.WithTimeout(ctx, 12*time.Second)
	defer deadlineCancel()

	client, err := nexus.NewClient(deadline, nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		HTTPClient: srv.Client(),
		Observer:   rec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close() //nolint:errcheck

	// Wait for the three failures + fallback to happen. Allow a bit of
	// slack on top of the 1+2+4s backoff sequence.
	deadlineHit := time.After(10 * time.Second)
	for {
		_, _, _, _, fallbacks := rec.snap()
		if len(fallbacks) >= 1 {
			if fallbacks[0] != nexus.FallbackReasonMaxErrors {
				t.Errorf("expected OnFallback(max-errors), got %q", fallbacks[0])
			}
			return
		}
		select {
		case <-deadlineHit:
			t.Fatalf("OnFallback never fired within deadline; recorded fallbacks=%v", fallbacks)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// ── 402 Payment Required → ErrBilling, halts background sync ─────────────────

func TestSync_402_ReturnsErrBilling(t *testing.T) {
	t.Parallel()
	billingActive := atomic.Bool{}
	billingActive.Store(true)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		if billingActive.Load() {
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(`{"error":"payment required"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(skPayload)
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	billingActive.Store(false) // first sync OK

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close() //nolint:errcheck
	if client.BillingOverdue() {
		t.Error("BillingOverdue should be false on a healthy initial sync")
	}

	// Flip the server into billing mode and force a sync.
	billingActive.Store(true)
	err = client.Sync(ctx)
	if !errors.Is(err, nexus.ErrBilling) {
		t.Fatalf("expected ErrBilling, got %v", err)
	}
	if !client.BillingOverdue() {
		t.Error("BillingOverdue should be true after a 402")
	}

	// Cache must remain valid for reads after 402.
	if _, ok := client.GetConfig("database.url"); !ok {
		t.Error("cache must continue serving the last known good values after 402")
	}

	// When billing comes good, a subsequent sync clears the flag.
	billingActive.Store(false)
	if err := client.Sync(ctx); err != nil {
		t.Fatalf("recovery sync failed: %v", err)
	}
	if client.BillingOverdue() {
		t.Error("BillingOverdue should clear after a successful sync")
	}
}

// ── kind=frontend → GetSecret returns ErrServiceKindMismatch ─────────────────

func TestGetSecret_KindFrontend_ReturnsServiceKindMismatch(t *testing.T) {
	t.Parallel()
	frontendPayload := map[string]any{
		"synced_at":    "2026-04-26T14:00:00Z",
		"key_type":     "sk",
		"service_kind": "frontend",
		"configs":      map[string]any{},
		"secrets":      map[string]any{}, // would be omitted in real life, but harmless here
		"flags":        map[string]any{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(frontendPayload)
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close() //nolint:errcheck
	if client.Kind() != "frontend" {
		t.Fatalf("expected Kind=frontend, got %q", client.Kind())
	}

	_, err = client.GetSecret("any.key")
	if !errors.Is(err, nexus.ErrServiceKindMismatch) {
		t.Errorf("expected ErrServiceKindMismatch, got %v", err)
	}
}

// ── WIF: explicit TokenSource exchanges and uses Bearer auth ─────────────────

func TestWIF_TokenExchange_BearerAuth(t *testing.T) {
	t.Parallel()
	const sessionToken = "session-jwt-abc123"

	gotBearerOnSync := atomic.Bool{}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/token-exchange", func(w http.ResponseWriter, r *http.Request) {
		// Decode body and verify it has an oidc_token.
		var body struct {
			OIDCToken string `json:"oidc_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.OIDCToken == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_token": sessionToken,
			"token_type":    "Bearer",
			"expires_in":    3600,
			"service_kind":  "backend",
			"wif_provider":  "kubernetes",
		})
	})
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer "+sessionToken {
			gotBearerOnSync.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(skPayload)
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		WIF: &nexus.WIFConfig{
			Enabled: true,
			TokenSource: func(_ context.Context) (string, error) {
				return "fake-oidc-token", nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClient with WIF failed: %v", err)
	}
	defer client.Close() //nolint:errcheck
	if !gotBearerOnSync.Load() {
		t.Error("expected the initial sync to be authenticated with Bearer <session_token>")
	}
	if client.Kind() != "backend" {
		t.Errorf("expected Kind=backend after token exchange, got %q", client.Kind())
	}
}

// ── WIF: token-exchange failure surfaces as ErrWIFTokenExchangeFailed ─────────

func TestWIF_TokenExchange_FailureWraps(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/token-exchange", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"backend down"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		WIF: &nexus.WIFConfig{
			Enabled: true,
			TokenSource: func(_ context.Context) (string, error) {
				return "fake-oidc-token", nil
			},
		},
	})
	if err == nil {
		t.Fatal("expected WIF token-exchange failure, got nil")
	}
	if !errors.Is(err, nexus.ErrWIFTokenExchangeFailed) {
		t.Errorf("expected ErrWIFTokenExchangeFailed (transitively), got %v", err)
	}
}

// ── Stream client split: user-supplied Timeout MUST NOT kill the stream ─────

// TestStreamClient_SplitFromSyncClient verifies that a Timeout-bearing
// http.Client passed via Config.HTTPClient does NOT cause the SSE stream to
// be terminated at the timeout boundary. The SDK derives a separate
// streaming client (Timeout=0) at construction time so SSE survives.
func TestStreamClient_SplitFromSyncClient(t *testing.T) {
	t.Parallel()
	// Stream handler holds the connection open and emits one event after the
	// short sync timeout would fire if it leaked into the stream client.
	streamConnected := make(chan struct{}, 1)
	emitEvent := make(chan struct{})
	streamHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		if ok {
			flusher.Flush()
		}
		select {
		case streamConnected <- struct{}{}:
		default:
		}
		// Wait until the test signals - well past the user client's Timeout.
		select {
		case <-emitEvent:
			_, _ = fmt.Fprint(w, "event: config.updated\ndata: {}\n\n")
			if ok {
				flusher.Flush()
			}
		case <-r.Context().Done():
			return
		}
		<-r.Context().Done()
	}
	srv := streamMockServer(t, streamHandler)
	defer srv.Close()

	rec := &recordingObserver{}

	// User-supplied client with a deliberately short Timeout - the kind of
	// thing every Go shop's default looks like.
	userClient := &http.Client{
		Timeout:   200 * time.Millisecond,
		Transport: srv.Client().Transport,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		APIKey:     testSKKey,
		HTTPClient: userClient,
		Observer:   rec,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close() //nolint:errcheck

	// Wait for the stream to be connected.
	select {
	case <-streamConnected:
	case <-time.After(2 * time.Second):
		t.Fatal("stream never connected")
	}

	// Sleep well past the user client's 200 ms Timeout - if the stream
	// client had inherited that Timeout, the SSE connection would have
	// been killed by now.
	time.Sleep(700 * time.Millisecond)

	// Emit an event and confirm the SDK still sees it (proving the stream
	// did NOT die at the user client's timeout boundary).
	close(emitEvent)
	deadline := time.After(2 * time.Second)
	for {
		_, events, _, _, fallbacks := rec.snap()
		if len(events) > 0 {
			if events[0] != "config.updated" {
				t.Errorf("expected first event to be config.updated, got %q", events[0])
			}
			if len(fallbacks) > 0 {
				t.Errorf("stream fell back unexpectedly: %v", fallbacks)
			}
			return
		}
		select {
		case <-deadline:
			_, _, _, _, fb := rec.snap()
			t.Fatalf("OnEvent never fired after the user-client Timeout window passed; "+
				"split-client fix is missing? fallbacks=%v", fb)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// ── WIF: empty TokenSource result surfaces as ErrWIFNotConfigured ────────────

func TestWIF_EmptyTokenSource_ReturnsNotConfigured(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_, err := nexus.NewClient(ctx, nexus.Config{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		WIF: &nexus.WIFConfig{
			Enabled: true,
			TokenSource: func(_ context.Context) (string, error) {
				return "", nil // empty token simulates a misconfigured environment
			},
		},
	})
	if err == nil {
		t.Fatal("expected ErrWIFNotConfigured when TokenSource returns empty")
	}
	if !errors.Is(err, nexus.ErrWIFNotConfigured) {
		t.Errorf("expected ErrWIFNotConfigured, got %v", err)
	}
}
