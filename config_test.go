package nexus

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestResolveEndpoint_Refuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, base string
		secrets    []string // substrings that must not appear in the error
	}{
		{name: "ftp on loopback", base: "ftp://localhost"},
		{name: "file on loopback", base: "file://localhost/x"},
		{name: "gopher on loopback ip", base: "gopher://127.0.0.1"},
		{name: "userinfo", base: "https://us3r:p4ss@svc.westyx.dev", secrets: []string{"us3r", "p4ss"}},
		{name: "query", base: "https://svc.westyx.dev?t0ken=1", secrets: []string{"t0ken"}},
		{name: "empty query", base: "https://svc.westyx.dev?"},
		{name: "fragment", base: "https://svc.westyx.dev#fr4g", secrets: []string{"fr4g"}},
		{name: "empty fragment", base: "https://svc.westyx.dev#"},
		{name: "plain http remote", base: "http://svc.westyx.dev"},
		{name: "opaque", base: "mailto:a@b"},
		{name: "no host", base: "https://"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := resolveEndpoint(tt.base)
			if err == nil {
				t.Fatalf("resolveEndpoint(%q) accepted it", tt.base)
			}
			for _, s := range tt.secrets {
				if strings.Contains(err.Error(), s) {
					t.Errorf("error %q echoes %q", err, s)
				}
			}
		})
	}
}

func TestResolveEndpoint_Accepts(t *testing.T) {
	t.Parallel()
	tests := []struct{ base, want string }{
		{"  https://svc.westyx.dev/  ", "https://svc.westyx.dev"},
		{"http://LOCALHOST:8080", "http://LOCALHOST:8080"},
		{"http://localhost.:8080", "http://localhost.:8080"},
		{"http://[::1]:8080", "http://[::1]:8080"},
		{"http://127.0.0.2", "http://127.0.0.2"},
		{"HTTPS://svc.westyx.dev/base/", "HTTPS://svc.westyx.dev/base"},
	}
	for _, tt := range tests {
		t.Run(tt.base, func(t *testing.T) {
			t.Parallel()
			got, _, err := resolveEndpoint(tt.base)
			if err != nil {
				t.Fatalf("resolveEndpoint(%q) = %v", tt.base, err)
			}
			if got != tt.want {
				t.Fatalf("resolveEndpoint(%q) = %q, want %q", tt.base, got, tt.want)
			}
		})
	}
}

func TestResolveEndpoint_UnparseableIsNotEchoed(t *testing.T) {
	t.Parallel()
	_, _, err := resolveEndpoint("https://svc.westyx.dev/%zz?token=abc")
	if err == nil {
		t.Fatal("accepted an unparseable endpoint")
	}
	for _, s := range []string{"%zz", "token", "abc"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error %q echoes %q", err, s)
		}
	}
}

func TestValidateAPIKey(t *testing.T) {
	t.Parallel()
	good := "wxs_" + strings.Repeat("ab", 32)
	if err := validateAPIKey(good); err != nil {
		t.Fatalf("validateAPIKey(valid) = %v", err)
	}
	for _, bad := range []string{"   ", "wxs_a\r\nX-Evil: 1", "wxs_\x00", "wxs_é", " " + good, good + "\n"} {
		err := validateAPIKey(bad)
		if err == nil {
			t.Errorf("validateAPIKey(%q) accepted it", bad)
			continue
		}
		if strings.Contains(err.Error(), "wxs_") {
			t.Errorf("error %q echoes the key", err)
		}
	}
}

func TestNewClient_RejectsMalformedAPIKey(t *testing.T) {
	t.Parallel()
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	for _, key := range []string{"   ", "wxs_a\r\nX-Evil: 1", " wxs_padded"} {
		_, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: key})
		if err == nil || !strings.Contains(err.Error(), "APIKey") || strings.Contains(err.Error(), "X-Evil") || strings.Contains(err.Error(), "wxs_") {
			t.Errorf("NewClient(%q) = %v, want an APIKey refusal that does not echo the key", key, err)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("%d requests were sent with a malformed key", n)
	}
}

// A consumer's client may carry a cookie jar for the rest of their application;
// none of its cookies may reach Nexus, and their client must keep its jar.
func TestNewClient_StripsConsumerCookieJar(t *testing.T) {
	t.Parallel()
	var cookies atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			cookies.Add(1)
		}
		http.SetCookie(w, &http.Cookie{Name: "nexus", Value: "set-by-server"})
		_, _ = w.Write([]byte(syncBody("", "")))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			cookies.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "app-cookie"}})
	consumer := &http.Client{Jar: jar}

	c, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey, HTTPClient: consumer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := cookies.Load(); n != 0 {
		t.Fatalf("%d Nexus requests carried a cookie", n)
	}
	if consumer.Jar != jar {
		t.Fatal("the consumer's client lost its jar")
	}
	for _, ck := range jar.Cookies(u) {
		if ck.Name == "nexus" {
			t.Fatal("a Nexus response cookie was stored in the consumer's jar")
		}
	}
}

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func clearClosedNetworkEnv(t *testing.T) {
	t.Helper()
	t.Setenv(ClosedNetworkEnv, "")
	t.Setenv(ProxyPortEnv, "")
	t.Setenv(ProxyURLEnv, "")
	t.Setenv(CACertEnv, "")
}

func assertResolvedProxy(t *testing.T, got *url.URL, want string) {
	t.Helper()
	if want == "" {
		if got != nil {
			t.Fatalf("proxyURL = %v, want nil", got)
		}
		return
	}
	if got == nil || got.String() != want {
		t.Fatalf("proxyURL = %v, want %s", got, want)
	}
}

func assertErrorRedacts(t *testing.T, name string, err error, secrets []string) {
	t.Helper()
	for _, sec := range secrets {
		if strings.Contains(err.Error(), sec) {
			t.Errorf("%s: error %q leaks %q", name, err, sec)
		}
	}
}

type closedNetworkCase struct {
	name      string
	env       map[string]string
	cfg       Config
	wantProxy string
	wantCA    string
	wantErr   bool
}

func runClosedNetworkCase(t *testing.T, tc closedNetworkCase) {
	t.Helper()
	clearClosedNetworkEnv(t)
	for k, v := range tc.env {
		t.Setenv(k, v)
	}
	got, err := resolveConfig(tc.cfg)
	if tc.wantErr {
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		return
	}
	if err != nil {
		t.Fatalf("resolveConfig = %v", err)
	}
	assertResolvedProxy(t, got.proxyURL, tc.wantProxy)
	if got.caCertFile != tc.wantCA {
		t.Fatalf("caCertFile = %q, want %q", got.caCertFile, tc.wantCA)
	}
}

func TestResolveConfig_ClosedNetworkPrecedence(t *testing.T) {
	const httpsBase = "https://svc.westyx.dev"
	cases := []closedNetworkCase{
		{name: "defaults unset", cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}},
		{name: "env true", env: map[string]string{ClosedNetworkEnv: "true"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}, wantProxy: "http://127.0.0.1:24790"},
		{name: "env 1", env: map[string]string{ClosedNetworkEnv: "1"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}, wantProxy: "http://127.0.0.1:24790"},
		{name: "env TRUE", env: map[string]string{ClosedNetworkEnv: "TRUE"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}, wantProxy: "http://127.0.0.1:24790"},
		{name: "env trimmed true", env: map[string]string{ClosedNetworkEnv: "  true  "}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}, wantProxy: "http://127.0.0.1:24790"},
		{name: "env false", env: map[string]string{ClosedNetworkEnv: "false"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}},
		{name: "env 0", env: map[string]string{ClosedNetworkEnv: "0"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}},
		{name: "env FALSE", env: map[string]string{ClosedNetworkEnv: "FALSE"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}},
		{name: "env whitespace", env: map[string]string{ClosedNetworkEnv: "   "}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}},
		{name: "env proxy port", env: map[string]string{ClosedNetworkEnv: "true", ProxyPortEnv: "  18080  "}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}, wantProxy: "http://127.0.0.1:18080"},
		{name: "explicit proxy port overrides env", env: map[string]string{ClosedNetworkEnv: "true", ProxyPortEnv: "18080"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, ProxyPort: intPtr(19090)}, wantProxy: "http://127.0.0.1:19090"},
		{name: "env proxy url implicitly enables", env: map[string]string{ProxyURLEnv: "  http://wxnet-sidecar:24790/  "}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey}, wantProxy: "http://wxnet-sidecar:24790"},
		{name: "explicit ClosedNetwork true honors env ProxyURL", env: map[string]string{ProxyURLEnv: "http://wxnet-sidecar:24790"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, ClosedNetwork: boolPtr(true)}, wantProxy: "http://wxnet-sidecar:24790"},
		{name: "explicit ProxyURL overrides env ProxyURL", env: map[string]string{ClosedNetworkEnv: "true", ProxyURLEnv: "http://env-sidecar:24790"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, ProxyURL: "http://explicit-sidecar:25000"}, wantProxy: "http://explicit-sidecar:25000"},
		{name: "explicit ClosedNetwork false overrides env vars", env: map[string]string{ClosedNetworkEnv: "true", ProxyURLEnv: "http://env-sidecar:24790"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, ClosedNetwork: boolPtr(false)}},
		{name: "explicit ProxyURL with ClosedNetwork false conflicts", cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, ClosedNetwork: boolPtr(false), ProxyURL: "http://wxnet-sidecar:24790"}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runClosedNetworkCase(t, tc)
		})
	}
}

func TestResolveConfig_CACertStandalone(t *testing.T) {
	const httpsBase = "https://svc.westyx.dev"
	clearClosedNetworkEnv(t)
	t.Setenv(CACertEnv, "  /tmp/env-ca.pem  ")

	got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey})
	if err != nil {
		t.Fatalf("resolveConfig = %v", err)
	}
	assertResolvedProxy(t, got.proxyURL, "")
	if got.caCertFile != "/tmp/env-ca.pem" {
		t.Fatalf("caCertFile = %q, want /tmp/env-ca.pem", got.caCertFile)
	}

	got, err = resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey, CACertFile: "  /tmp/cfg-ca.pem  "})
	if err != nil {
		t.Fatalf("resolveConfig override = %v", err)
	}
	if got.caCertFile != "/tmp/cfg-ca.pem" {
		t.Fatalf("caCertFile = %q, want /tmp/cfg-ca.pem", got.caCertFile)
	}
}

func TestResolveConfig_RejectsInvalidExplicitProxyPort(t *testing.T) {
	const httpsBase = "https://svc.westyx.dev"
	clearClosedNetworkEnv(t)
	for _, port := range []int{0, -1, 65536} {
		for _, cfg := range []Config{
			{BaseURL: httpsBase, APIKey: hardeningKey, ClosedNetwork: boolPtr(false), ProxyPort: intPtr(port)},
			{BaseURL: httpsBase, APIKey: hardeningKey, ProxyURL: "http://sidecar:24790", ProxyPort: intPtr(port)},
		} {
			if _, err := resolveConfig(cfg); err == nil {
				t.Errorf("port=%d cfg=%+v: expected error", port, cfg)
			}
		}
	}
}

func TestResolveConfig_RejectsInvalidEnvProxyPort(t *testing.T) {
	const httpsBase = "https://svc.westyx.dev"
	clearClosedNetworkEnv(t)
	t.Setenv(ClosedNetworkEnv, "false")
	for _, raw := range []string{"0", "-5", "65536", "abc", "12.3"} {
		t.Setenv(ProxyPortEnv, raw)
		if _, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey}); err == nil {
			t.Errorf("WESTYX_PROXY_PORT=%q: expected error", raw)
		}
	}
}

func TestResolveConfig_RejectsInvalidEnvClosedNetwork(t *testing.T) {
	const httpsBase = "https://svc.westyx.dev"
	clearClosedNetworkEnv(t)
	for _, raw := range []string{"yes", "2", "maybe"} {
		t.Setenv(ClosedNetworkEnv, raw)
		if _, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey}); err == nil {
			t.Errorf("WESTYX_CLOSED_NETWORK=%q: expected error", raw)
		}
	}
}

func TestResolveConfig_RejectsInvalidProxyURLAndRedacts(t *testing.T) {
	const httpsBase = "https://svc.westyx.dev"
	clearClosedNetworkEnv(t)

	tests := []struct {
		name    string
		raw     string
		secrets []string
	}{
		{name: "https scheme", raw: "https://wxnet-sidecar:24790"},
		{name: "socks5 scheme", raw: "socks5://wxnet-sidecar:1080"},
		{name: "no host", raw: "http://"},
		{name: "port only no hostname", raw: "http://:24790"},
		{name: "non-root path", raw: "http://wxnet-sidecar:24790/prefix"},
		{name: "query", raw: "http://wxnet-sidecar:24790?tok=s3cr3t", secrets: []string{"s3cr3t", "tok"}},
		{name: "empty query", raw: "http://wxnet-sidecar:24790?"},
		{name: "fragment", raw: "http://wxnet-sidecar:24790#fr4g", secrets: []string{"fr4g"}},
		{name: "empty fragment", raw: "http://wxnet-sidecar:24790#"},
		{name: "userinfo", raw: "http://us3r:p4ss@wxnet-sidecar:24790", secrets: []string{"us3r", "p4ss"}},
		{name: "userinfo username only", raw: "http://us3r@wxnet-sidecar:24790", secrets: []string{"us3r"}},
		{name: "malformed single slash userinfo", raw: "http:/us3r:p4ss@wxnet-sidecar:24790", secrets: []string{"us3r", "p4ss"}},
		{name: "malformed triple slash userinfo", raw: "http:///us3r:p4ss@wxnet-sidecar:24790", secrets: []string{"us3r", "p4ss"}},
		{name: "userinfo in path", raw: "http://wxnet-sidecar/us3r:p4ss@x", secrets: []string{"us3r", "p4ss"}},
		{name: "userinfo without scheme", raw: "us3r:p4ss@wxnet-sidecar:24790", secrets: []string{"us3r", "p4ss"}},
		{name: "out of range port", raw: "http://wxnet-sidecar:70000"},
		{name: "zero port", raw: "http://wxnet-sidecar:0"},
		{name: "unparseable", raw: "http://wxnet-sidecar/%zz?tok=abc", secrets: []string{"%zz", "tok", "abc"}},
	}
	for _, tt := range tests {
		_, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey, ProxyURL: tt.raw})
		if err == nil {
			t.Errorf("%s: ProxyURL=%q accepted", tt.name, tt.raw)
			continue
		}
		assertErrorRedacts(t, tt.name, err, tt.secrets)
	}
}

func TestResolveConfig_RejectsNonHTTPSBaseURLWithProxy(t *testing.T) {
	clearClosedNetworkEnv(t)
	t.Setenv(ClosedNetworkEnv, "true")
	if _, err := resolveConfig(Config{BaseURL: "http://127.0.0.1:8080", APIKey: hardeningKey}); err == nil {
		t.Fatal("expected error for http:// loopback BaseURL when proxy mode is active")
	}
	t.Setenv(ClosedNetworkEnv, "")
	if _, err := resolveConfig(Config{
		BaseURL:  "http://localhost:8080",
		APIKey:   hardeningKey,
		ProxyURL: "http://127.0.0.1:24790",
	}); err == nil {
		t.Fatal("expected error for http:// localhost BaseURL when ProxyURL is active")
	}
}

func TestResolveConfig_RejectsCustomHTTPClientWithProxyOrCA(t *testing.T) {
	const httpsBase = "https://svc.westyx.dev"
	custom := &http.Client{}

	t.Run("allowed when only disabled or port set", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "false")
		t.Setenv(ProxyPortEnv, "24790")
		t.Setenv(ProxyURLEnv, "")
		t.Setenv(CACertEnv, "")
		if _, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey, HTTPClient: custom}); err != nil {
			t.Fatalf("expected custom HTTPClient to be accepted when proxy and CA are inactive, got %v", err)
		}
	})

	cases := []struct {
		name string
		env  map[string]string
		cfg  Config
	}{
		{name: "ClosedNetwork config", cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, HTTPClient: custom, ClosedNetwork: boolPtr(true)}},
		{name: "ClosedNetwork env", env: map[string]string{ClosedNetworkEnv: "true"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, HTTPClient: custom}},
		{name: "ProxyURL config", cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, HTTPClient: custom, ProxyURL: "http://127.0.0.1:24790"}},
		{name: "ProxyURL env", env: map[string]string{ProxyURLEnv: "http://127.0.0.1:24790"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, HTTPClient: custom}},
		{name: "CACertFile config", cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, HTTPClient: custom, CACertFile: "/tmp/ca.pem"}},
		{name: "CACert env", env: map[string]string{CACertEnv: "/tmp/ca.pem"}, cfg: Config{BaseURL: httpsBase, APIKey: hardeningKey, HTTPClient: custom}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(ClosedNetworkEnv, "")
			t.Setenv(ProxyPortEnv, "")
			t.Setenv(ProxyURLEnv, "")
			t.Setenv(CACertEnv, "")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if _, err := resolveConfig(tc.cfg); err == nil {
				t.Fatalf("%s: expected fail-closed error when HTTPClient is injected", tc.name)
			}
		})
	}
}
