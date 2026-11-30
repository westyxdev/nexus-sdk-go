package nexus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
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

// wifServer is a Nexus with a token exchange. Every exchange issues "sess-N"; the
// handlers can be scripted per call; the stream accepts events pushed on events.
type wifServer struct {
	*httptest.Server
	exchanges atomic.Int64
	syncs     atomic.Int64
	streams   atomic.Int64
	expiresIn atomic.Int64
	events    chan string
	mu        sync.Mutex
	auths     []string // Authorization / X-Nexus-API-Key of each /v1/sync
	exchange  func(n int64, w http.ResponseWriter, r *http.Request) bool
	sync      func(n int64, w http.ResponseWriter, r *http.Request) bool
}

func newWIFServer(t *testing.T) *wifServer {
	t.Helper()
	ws := &wifServer{events: make(chan string, 8)}
	ws.expiresIn.Store(3600)
	ws.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token-exchange":
			n := ws.exchanges.Add(1)
			if ws.exchange != nil && ws.exchange(n, w, r) {
				return
			}
			fmt.Fprintf(w, `{"session_token":"sess-%d","token_type":"Bearer","expires_in":%d,"service_kind":"backend"}`, n, ws.expiresIn.Load())
		case "/v1/sync":
			n := ws.syncs.Add(1)
			ws.mu.Lock()
			ws.auths = append(ws.auths, r.Header.Get("Authorization")+"|"+r.Header.Get("X-Nexus-API-Key"))
			ws.mu.Unlock()
			if ws.sync != nil && ws.sync(n, w, r) {
				return
			}
			_, _ = w.Write([]byte(syncBody("", "")))
		case "/v1/stream":
			ws.streams.Add(1)
			ws.mu.Lock()
			ws.auths = append(ws.auths, "stream:"+r.Header.Get("Authorization"))
			ws.mu.Unlock()
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case ev := <-ws.events:
					fmt.Fprintf(w, "event: %s\n\n", ev)
					w.(http.Flusher).Flush()
				}
			}
		}
	}))
	t.Cleanup(ws.Close)
	return ws
}

func (ws *wifServer) lastAuth() string {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if len(ws.auths) == 0 {
		return ""
	}
	return ws.auths[len(ws.auths)-1]
}

// lastSyncAuth is the credential of the latest /v1/sync, ignoring stream connects.
func (ws *wifServer) lastSyncAuth() string {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	for i := len(ws.auths) - 1; i >= 0; i-- {
		if !strings.HasPrefix(ws.auths[i], "stream:") {
			return ws.auths[i]
		}
	}
	return ""
}

func wifClient(t *testing.T, ws *wifServer, mutate func(*Config)) *Client {
	t.Helper()
	cfg := Config{BaseURL: ws.URL, WIF: &WIFConfig{Enabled: true, TokenSource: func(context.Context) (string, error) {
		return "h.p.s", nil
	}}}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := NewClient(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestAuthExpiring_RenewsAndReopensStream(t *testing.T) {
	t.Parallel()
	ws := newWIFServer(t)
	_ = wifClient(t, ws, nil)
	waitFor(t, func() bool { return ws.streams.Load() == 1 })
	ws.events <- "auth_expiring"
	waitFor(t, func() bool { return ws.exchanges.Load() == 2 && ws.streams.Load() == 2 })
	if a := ws.lastAuth(); a != "stream:Bearer sess-2" {
		t.Fatalf("the reopened stream used %q, want the renewed session", a)
	}
	ws.events <- "auth_expiring"
	time.Sleep(200 * time.Millisecond)
	if n := ws.exchanges.Load(); n != 2 {
		t.Fatalf("a second auth_expiring within a minute ran exchange #%d", n)
	}
}

func TestSession_ShortLifetimeDoesNotStorm(t *testing.T) {
	t.Parallel()
	ws := newWIFServer(t)
	ws.expiresIn.Store(10)
	clock := newFakeClock()
	c := wifClient(t, ws, func(cfg *Config) { cfg.testNow = clock.Now })
	for range 1000 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ws.URL, nil)
		if err := c.applyAuth(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		clock.Advance(4 * time.Millisecond)
	}
	if n := ws.exchanges.Load(); n != 1 {
		t.Fatalf("%d exchanges in 4 s of a 10 s session", n)
	}
	clock.Advance(1500 * time.Millisecond)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ws.URL, nil)
	_ = c.applyAuth(t.Context(), req)
	if n := ws.exchanges.Load(); n != 2 {
		t.Fatalf("%d exchanges past half the lifetime, want a renewal", n)
	}
}

func TestSession_ExpiresInOverflowClamped(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		expiresIn int64
		want      time.Duration
	}{
		{9223372036854775807, 24 * time.Hour},
		{-5, time.Hour},
		{0, time.Hour},
	} {
		ws := newWIFServer(t)
		ws.expiresIn.Store(tt.expiresIn)
		clock := newFakeClock()
		c := wifClient(t, ws, func(cfg *Config) { cfg.testNow = clock.Now })
		c.sessionMu.Lock()
		got := c.session.expires.Sub(clock.Now())
		c.sessionMu.Unlock()
		if got != tt.want {
			t.Errorf("expires_in %d: session lasts %s, want %s", tt.expiresIn, got, tt.want)
		}
	}
}

func TestSession_WaiterHonoursContext(t *testing.T) {
	t.Parallel()
	ws := newWIFServer(t)
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	ws.exchange = func(n int64, w http.ResponseWriter, r *http.Request) bool {
		if n > 1 {
			select {
			case <-block:
			case <-r.Context().Done():
			}
		}
		return false
	}
	c := wifClient(t, ws, nil)
	go func() { _ = c.refreshSession(context.Background(), true) }()
	waitFor(t, func() bool { return ws.exchanges.Load() == 2 })
	c.sessionMu.Lock()
	c.session.expires = c.clock() // force the waiter into the refresh
	c.sessionMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := c.refreshSession(ctx, false)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("waiter returned %v after %s, want its own deadline", err, time.Since(start))
	}
}

func TestSession_LeaderCancellationDoesNotFailWaiters(t *testing.T) {
	t.Parallel()
	ws := newWIFServer(t)
	release := make(chan struct{})
	ws.exchange = func(n int64, w http.ResponseWriter, r *http.Request) bool {
		if n > 1 {
			<-release
		}
		return false
	}
	c := wifClient(t, ws, nil)
	c.sessionMu.Lock()
	c.session.expires = c.clock()
	c.sessionMu.Unlock()
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() { leaderDone <- c.refreshSession(leaderCtx, false) }()
	waitFor(t, func() bool { return ws.exchanges.Load() == 2 })
	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := range 5 {
		wg.Go(func() { errs[i] = c.refreshSession(context.Background(), false) })
	}
	cancelLeader()
	if err := <-leaderDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader = %v, want its own cancellation", err)
	}
	close(release)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("waiter %d = %v, want the renewed session", i, err)
		}
	}
	c.sessionMu.Lock()
	token := c.session.token
	c.sessionMu.Unlock()
	if token != "sess-2" {
		t.Fatalf("session = %q, want sess-2", token)
	}
}

// A refusal inside the token exchange is never hidden behind the session still
// held or behind the API key.
func TestExchange_RefusalsPropagate(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		status int
		body   string
		want   func(error) bool
		halt   HaltReason
	}{
		{401, `{"error":"invalid_credentials"}`, func(e error) bool { return errors.Is(e, ErrUnauthorized) }, HaltUnauthorized},
		{403, `{"error":"environment_disabled"}`, func(e error) bool { return errors.Is(e, ErrEnvironmentDisabled) }, HaltEnvironmentDisabled},
		{410, `{"error":"tenant_deleted"}`, func(e error) bool { return errors.Is(e, ErrTenantDeleted) }, HaltTenantDeleted},
		{423, `{"error":"service_locked"}`, func(e error) bool { return errors.Is(e, ErrServiceLocked) }, HaltServiceLocked},
		{429, fmt.Sprintf(quarantineBodyFmt, "2999-01-01T00:00:00Z"), func(e error) bool {
			var q *QuarantinedError
			return errors.As(e, &q)
		}, HaltQuarantined},
	} {
		for _, withKey := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/apikey=%v", tt.status, withKey), func(t *testing.T) {
				t.Parallel()
				checkExchangeRefusal(t, tt.status, tt.body, withKey, tt.want, tt.halt)
			})
		}
	}
}

// checkExchangeRefusal answers the renewal of a still-valid session with status and
// body and checks that Sync returns that refusal, records halt, and sends no sync
// with another credential.
func checkExchangeRefusal(t *testing.T, status int, body string, withKey bool, want func(error) bool, halt HaltReason) {
	t.Helper()
	ws := newWIFServer(t)
	ws.exchange = func(n int64, w http.ResponseWriter, _ *http.Request) bool {
		if n == 1 {
			return false
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
		return true
	}
	c := wifClient(t, ws, func(cfg *Config) {
		if withKey {
			cfg.APIKey = hardeningKey
		}
	})
	// The held session is still valid, but inside the refresh window.
	setSessionExpiry(c, 30*time.Second)
	before := ws.syncs.Load()
	if err := c.Sync(t.Context()); !want(err) {
		t.Fatalf("Sync = %v", err)
	}
	if got := c.HaltReason(); got != halt {
		t.Fatalf("HaltReason = %q, want %q", got, halt)
	}
	if n := ws.syncs.Load() - before; n != 0 {
		t.Fatalf("%d syncs were sent with the other credential after a refusal", n)
	}
}

func TestExchange_TransportErrorFallsBack(t *testing.T) {
	t.Parallel()
	ws := newWIFServer(t)
	ws.exchange = func(n int64, w http.ResponseWriter, _ *http.Request) bool {
		if n == 1 {
			return false
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	c := wifClient(t, ws, func(cfg *Config) { cfg.APIKey = hardeningKey })
	c.sessionMu.Lock()
	c.session = nil
	c.sessionMu.Unlock()
	if err := c.Sync(t.Context()); err != nil {
		t.Fatalf("Sync = %v, want the API-key fallback", err)
	}
	if a := ws.lastSyncAuth(); a != "|"+hardeningKey {
		t.Fatalf("sync carried %q, want the API key", a)
	}
}

func TestExchange_ErrorWrapsBothSentinels(t *testing.T) {
	t.Parallel()
	ws := newWIFServer(t)
	ws.exchange = func(_ int64, w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusLocked)
		_, _ = w.Write([]byte(`{"error":"service_locked"}`))
		return true
	}
	_, err := NewClient(t.Context(), Config{BaseURL: ws.URL, WIF: &WIFConfig{Enabled: true,
		TokenSource: func(context.Context) (string, error) { return "h.p.s", nil }}})
	if !errors.Is(err, ErrServiceLocked) || !errors.Is(err, ErrWIFTokenExchangeFailed) {
		t.Fatalf("NewClient = %v, want both ErrServiceLocked and ErrWIFTokenExchangeFailed", err)
	}
}

// #307: a 401 on a request that carried the session drops it and renews once.
func TestWIF_401RenewsSessionAndRetriesOnce(t *testing.T) {
	t.Parallel()
	ws := newWIFServer(t)
	ws.sync = func(n int64, w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") == "Bearer sess-1" && n > 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		return false
	}
	c := wifClient(t, ws, nil)
	if err := c.Sync(t.Context()); err != nil {
		t.Fatalf("Sync after a rejected session = %v, want a renewal and a retry", err)
	}
	if ws.exchanges.Load() != 2 || c.HaltReason() != HaltNone {
		t.Fatalf("exchanges = %d, halt = %q", ws.exchanges.Load(), c.HaltReason())
	}
	// A rejection of the renewed session as well is a real 401.
	ws.sync = func(int64, http.ResponseWriter, *http.Request) bool { return false }
	ws.sync = func(_ int64, w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusUnauthorized)
		return true
	}
	if err := c.Sync(t.Context()); !errors.Is(err, ErrUnauthorized) || c.HaltReason() != HaltUnauthorized {
		t.Fatalf("second rejection: %v, halt %q", err, c.HaltReason())
	}
}

// recordingProxy counts requests a client sent through it.
func recordingProxy(t *testing.T) (*httptest.Server, *atomic.Int64) {
	var n atomic.Int64
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(p.Close)
	return p, &n
}

// nonLoopbackListener listens on a non-loopback address of this host: Go's
// ProxyFromEnvironment never proxies loopback, so only such an address proves the
// metadata client itself refuses the proxy.
func nonLoopbackListener(t *testing.T) net.Listener {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
			if ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(ipn.IP.String(), "0")); err == nil {
				return ln
			}
		}
	}
	t.Skip("no non-loopback IPv4 address to listen on")
	return nil
}

// Not parallel: t.Setenv.
func TestMetadata_NeverProxied(t *testing.T) {
	proxy, through := recordingProxy(t)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	md := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "oauth2") {
			_, _ = w.Write([]byte(`{"access_token":"h.p.s"}`))
			return
		}
		_, _ = w.Write([]byte("h.p.s"))
	}))
	md.Listener = nonLoopbackListener(t)
	md.Start()
	t.Cleanup(md.Close)
	meta := newMetadataClient()
	if tr, ok := meta.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatal("the metadata client's transport consults a proxy")
	}
	if _, err := gcpTokenSourceAt(meta, md.URL, "aud")(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := azureTokenSourceAt(meta, md.URL+"/oauth2", "api://x")(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !probeMetadata(t.Context(), meta, md.URL, "Metadata-Flavor", "Google") {
		t.Fatal("the probe did not reach the metadata server")
	}
	if n := through.Load(); n != 0 {
		t.Fatalf("%d metadata requests went through HTTP_PROXY", n)
	}
}

func TestMetadata_RefusesRedirect(t *testing.T) {
	t.Parallel()
	var landed atomic.Int64
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		landed.Add(1)
		_, _ = w.Write([]byte("h.p.s"))
	}))
	t.Cleanup(elsewhere.Close)
	md := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(md.Close)
	if _, err := gcpTokenSourceAt(newMetadataClient(), md.URL, "aud")(t.Context()); err == nil {
		t.Fatal("a redirected metadata response was accepted")
	}
	if landed.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
}

func TestMetadata_OversizeFails(t *testing.T) {
	t.Parallel()
	md := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), 65<<10))
	}))
	t.Cleanup(md.Close)
	if _, err := gcpTokenSourceAt(newMetadataClient(), md.URL, "aud")(t.Context()); err == nil {
		t.Fatal("a 65 KiB metadata body was accepted (truncated) instead of refused")
	}
}

func TestProbe_HonoursContext(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { // accept and never answer
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if probeMetadata(ctx, newMetadataClient(), "http://"+ln.Addr().String()+"/", "Metadata", "true") {
		t.Fatal("a probe on a cancelled context succeeded")
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("a probe on a cancelled context took %s", d)
	}
}

func TestReadTokenFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	plain := filepath.Join(dir, "token")
	if err := os.WriteFile(plain, []byte("h.p.s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readTokenFile(plain, maxTokenFileBytes); err != nil || got != "h.p.s" {
		t.Fatalf("trailing newline: %q, %v", got, err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, bytes.Repeat([]byte("a"), maxTokenFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readTokenFile(big, maxTokenFileBytes); err == nil {
		t.Fatal("an oversize token file was accepted")
	}
}

func TestValidateOIDCToken(t *testing.T) {
	t.Parallel()
	if got, err := validateOIDCToken(" h.p.s\r\n"); err != nil || got != "h.p.s" {
		t.Fatalf("surrounding whitespace: %q, %v", got, err)
	}
	for _, bad := range []string{"", "  ", "a b", "a\x00b", "é", "a\tb"} {
		if _, err := validateOIDCToken(bad); !errors.Is(err, ErrWIFNotConfigured) {
			t.Errorf("validateOIDCToken(%q) = %v, want ErrWIFNotConfigured", bad, err)
		}
	}
}

func TestAzureIMDSAudience_Strict(t *testing.T) {
	t.Setenv(azureFederatedTokenEnv, "")
	for _, bad := range []string{"https://management.azure.com", " api://x", "api://x ", "api://x y", "api://", "", defaultWIFAudience} {
		if _, err := azureExchangeSource(&WIFConfig{Audience: bad}, newMetadataClient()); err == nil || !strings.Contains(err.Error(), "api://<client-id>") {
			t.Errorf("audience %q: %v, want a refusal naming api://<client-id>", bad, err)
		}
	}
	if _, err := azureExchangeSource(&WIFConfig{Audience: "api://11111111-2222-3333-4444-555555555555"}, newMetadataClient()); err != nil {
		t.Fatalf("a valid audience was refused: %v", err)
	}
	f := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(f, []byte("h.p.s"), 0o600)
	t.Setenv(azureFederatedTokenEnv, f)
	if _, err := azureExchangeSource(&WIFConfig{Audience: "https://management.azure.com"}, newMetadataClient()); err != nil {
		t.Fatalf("the projected-token path checked the audience: %v", err)
	}
}

// #296: an entry is used only for the origin it was stored for.
func TestDeveloper_MatchedByOrigin(t *testing.T) {
	for _, tt := range []struct {
		entry, base string
		want        bool
	}{
		{"https://localhost:8080", "http://localhost:8080", false},
		{"http://localhost:8080", "http://localhost:8080", true},
		{"https://h.westyx.dev:443", "https://h.westyx.dev", true},
		{"https://h.westyx.dev", "https://h.westyx.dev:443", true},
		{"https://127.0.0.1:8443", "https://127.0.0.1:9443", false},
		{"http://[::1]:8080", "http://[::1]:8080", true},
		{"https://H.WESTYX.dev/path", "https://h.westyx.dev", true},
	} {
		if got := sameOrigin(tt.entry, tt.base); got != tt.want {
			t.Errorf("sameOrigin(%q, %q) = %v, want %v", tt.entry, tt.base, got, tt.want)
		}
	}
}

// D6: auto-detection that settles on the developer credential says so.
func TestAuto_DeveloperSelectionLogsWarn(t *testing.T) {
	noEnvToken(t)
	t.Setenv(awsTokenEnv, "")
	t.Setenv(azureFederatedTokenEnv, "")
	if _, err := os.Stat(k8sTokenPath); err == nil {
		t.Skip("running inside Kubernetes")
	}
	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("svc", "https://host.westyx.dev", "the-token", time.Now().Add(time.Hour)))
	var logs bytes.Buffer
	l := slog.New(slog.NewTextHandler(&logs, nil))
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond) // probes give up at once
	defer cancel()
	src, err := resolveWIFSource(ctx, &WIFConfig{Enabled: true}, ExchangeTarget{ServerID: "host.westyx.dev", BaseURL: "https://host.westyx.dev"}, dir, l)
	if err != nil || src.provider != WIFProviderDeveloper {
		t.Fatalf("resolveWIFSource = %+v, %v", src, err)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "developer") {
		t.Fatalf("no Warn naming the developer credential: %q", logs.String())
	}
}
