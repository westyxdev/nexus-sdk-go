package nexus

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func generateTestCAAndServerCert(t *testing.T) (caPEMPath string, serverCert tls.Certificate) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Westyx Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	caPath := filepath.Join(t.TempDir(), "test-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
	}
	return caPath, cert
}

func startConnectProxy(t *testing.T) (port int, connectCount *atomic.Int64, lastTarget *atomic.Value) {
	t.Helper()

	var count atomic.Int64
	var target atomic.Value
	target.Store("")

	var wg sync.WaitGroup
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
				return
			}
			count.Add(1)
			target.Store(r.Host)

			dialer := &net.Dialer{Timeout: 5 * time.Second}
			upstream, err := dialer.DialContext(r.Context(), "tcp", r.Host)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upstream.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, rw, err := hj.Hijack()
			if err != nil {
				_ = upstream.Close()
				return
			}
			if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				_ = clientConn.Close()
				_ = upstream.Close()
				return
			}
			if err := rw.Flush(); err != nil {
				_ = clientConn.Close()
				_ = upstream.Close()
				return
			}
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(upstream, clientConn)
				_ = upstream.Close()
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(clientConn, upstream)
				_ = clientConn.Close()
			}()
		}),
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		wg.Wait()
	})
	return ln.Addr().(*net.TCPAddr).Port, &count, &target
}

type proxyTestBackend struct {
	srv             *httptest.Server
	exchanged       atomic.Int64
	streamConnected atomic.Int64
	sseSent         chan struct{}
}

func startProxyTestBackend(t *testing.T, cert tls.Certificate) *proxyTestBackend {
	t.Helper()
	b := &proxyTestBackend{sseSent: make(chan struct{})}
	var synced atomic.Int64
	var updated atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc(tokenExchangePath, func(w http.ResponseWriter, _ *http.Request) {
		b.exchanged.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_token": "sess-via-proxy",
			"expires_in":    3600,
			"service_kind":  ServiceKindBackend,
		})
	})
	mux.HandleFunc(syncPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(headerAuth) != bearerPrefix+"sess-via-proxy" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		val := "v1"
		if updated.Load() || synced.Add(1) > 1 {
			val = "v2"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"synced_at":    "2026-01-01T00:00:00Z",
			"key_type":     keyTypeSK,
			"service_kind": ServiceKindBackend,
			"configs":      map[string]any{"greeting": map[string]any{"value": val, "source": "service"}},
			"secrets":      map[string]any{},
			"flags":        map[string]any{},
		})
	})
	mux.HandleFunc(streamPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(headerAuth) != bearerPrefix+"sess-via-proxy" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		flusher.Flush()
		if b.streamConnected.Add(1) == 1 {
			updated.Store(true)
			_, _ = w.Write([]byte("event: config.updated\ndata: {}\n\n"))
			flusher.Flush()
			close(b.sseSent)
		}
		<-r.Context().Done()
	})

	b.srv = httptest.NewUnstartedServer(mux)
	b.srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	b.srv.StartTLS()
	t.Cleanup(b.srv.Close)
	return b
}

func waitForConfigValue(t *testing.T, c *Client, key, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if v, ok := c.GetConfig(key); ok && v == want {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	if v, ok := c.GetConfig(key); ok && v == want {
		return
	}
	v, ok := c.GetConfig(key)
	t.Fatalf("%s = %v (ok=%v), want %s after SSE update", key, v, ok, want)
}

func TestClient_SyncStreamAndTokenExchange_ThroughConnectProxyAndCustomCA(t *testing.T) {
	caPath, cert := generateTestCAAndServerCert(t)
	proxyPort, connectCount, lastTarget := startConnectProxy(t)
	backend := startProxyTestBackend(t, cert)

	clearClosedNetworkEnv(t)

	c, err := NewClient(t.Context(), Config{
		BaseURL:       backend.srv.URL,
		ClosedNetwork: boolPtr(true),
		ProxyPort:     intPtr(proxyPort),
		CACertFile:    caPath,
		WIF: &WIFConfig{
			Enabled: true,
			TokenSource: func(context.Context) (string, error) {
				return "oidc-token-for-proxy-test", nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClient through CONNECT proxy with custom CA failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	select {
	case <-backend.sseSent:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SSE stream connection through CONNECT proxy")
	}

	waitForConfigValue(t, c, "greeting", "v2")
	if backend.exchanged.Load() < 1 {
		t.Fatal("expected /v1/auth/token-exchange to be called")
	}
	if backend.streamConnected.Load() < 1 {
		t.Fatal("expected /v1/stream to connect")
	}
	if connectCount.Load() < 2 {
		t.Fatalf("expected at least 2 CONNECT tunnels (request + stream), got %d", connectCount.Load())
	}
	u, _ := url.Parse(backend.srv.URL)
	if got := lastTarget.Load().(string); got != u.Host {
		t.Fatalf("CONNECT target = %q, want %q", got, u.Host)
	}
}

func TestClient_CustomCAOnly_WithoutProxy(t *testing.T) {
	caPath, cert := generateTestCAAndServerCert(t)

	mux := http.NewServeMux()
	mux.HandleFunc(syncPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"synced_at":    "2026-01-01T00:00:00Z",
			"key_type":     keyTypeSK,
			"service_kind": ServiceKindBackend,
			"configs":      map[string]any{"mode": map[string]any{"value": "ca-only", "source": "service"}},
			"secrets":      map[string]any{},
			"flags":        map[string]any{},
		})
	})
	mux.HandleFunc(streamPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	t.Setenv(ClosedNetworkEnv, "")
	t.Setenv(ProxyPortEnv, "")
	t.Setenv(ProxyURLEnv, "")
	t.Setenv(CACertEnv, caPath)

	c, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey})
	if err != nil {
		t.Fatalf("NewClient with WESTYX_CA_CERT only failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	if v, ok := c.GetConfig("mode"); !ok || v != "ca-only" {
		t.Fatalf("mode = %v (ok=%v), want ca-only", v, ok)
	}
}

func TestLoadRootCAs_RejectsInvalidFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	emptyPath := filepath.Join(dir, "empty.pem")
	commentPath := filepath.Join(dir, "comment.pem")
	badPath := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(commentPath, []byte("# only a comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte("-----BEGIN CERTIFICATE-----\nnot-valid-base64\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{filepath.Join(dir, "missing.pem"), dir, emptyPath, commentPath, badPath} {
		if _, err := loadRootCAs(path); err == nil {
			t.Errorf("loadRootCAs(%q) succeeded, want error", path)
		}
	}
	oversizedPath := filepath.Join(dir, "oversized.pem")
	if err := os.WriteFile(oversizedPath, make([]byte, maxCACertBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRootCAs(oversizedPath); err == nil {
		t.Error("loadRootCAs(oversized) succeeded, want error")
	}
}

func TestWIFMetadataAndEntraClients_BypassNexusProxyAndCA(t *testing.T) {
	caPath, _ := generateTestCAAndServerCert(t)
	t.Setenv(ClosedNetworkEnv, "true")
	t.Setenv(ProxyURLEnv, "http://127.0.0.1:24790")
	t.Setenv(CACertEnv, caPath)
	t.Setenv("HTTPS_PROXY", "http://corp-proxy.internal:8080")
	t.Setenv("NO_PROXY", "")

	meta := newMetadataClient()
	mt, ok := meta.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("metadata transport = %T, want *http.Transport", meta.Transport)
	}
	if mt.Proxy != nil {
		t.Fatal("metadata client must keep Proxy == nil")
	}
	if mt.TLSClientConfig != nil && mt.TLSClientConfig.RootCAs != nil {
		t.Fatal("metadata client must not inherit Nexus RootCAs")
	}

	entra := newEntraTokenClient()
	et, ok := entra.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("entra transport = %T, want *http.Transport", entra.Transport)
	}
	if et.TLSClientConfig != nil && et.TLSClientConfig.RootCAs != nil {
		t.Fatal("entra client must not inherit Nexus RootCAs")
	}
	if et.Proxy == nil {
		t.Fatal("entra client must keep ProxyFromEnvironment")
	}
	if reflect.ValueOf(et.Proxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("entra client must use http.ProxyFromEnvironment directly, not the Nexus proxy")
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://login.microsoftonline.com/tenant/oauth2/v2.0/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxyURL, err := et.Proxy(req)
	if err != nil {
		t.Fatal(err)
	}
	if proxyURL != nil && strings.Contains(proxyURL.String(), "24790") {
		t.Fatalf("entra client routed through Nexus proxy: %v", proxyURL)
	}
}
