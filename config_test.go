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

func TestResolveConfig_ClosedNetworkPrecedence(t *testing.T) {
	const httpsBase = "https://svc.westyx.dev"

	t.Run("defaults unset", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "")
		t.Setenv(ProxyPortEnv, "")
		t.Setenv(ProxyURLEnv, "")
		t.Setenv(CACertEnv, "")
		got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey})
		if err != nil {
			t.Fatalf("resolveConfig = %v", err)
		}
		if got.proxyURL != nil || got.caCertFile != "" {
			t.Fatalf("got proxyURL=%v caCertFile=%q, want nil and empty", got.proxyURL, got.caCertFile)
		}
	})

	t.Run("env closed network true variants use default port", func(t *testing.T) {
		for _, val := range []string{"true", "1", "TRUE", "  true  "} {
			t.Setenv(ClosedNetworkEnv, val)
			t.Setenv(ProxyPortEnv, "")
			t.Setenv(ProxyURLEnv, "")
			got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey})
			if err != nil {
				t.Fatalf("val=%q: resolveConfig = %v", val, err)
			}
			want := "http://127.0.0.1:24790"
			if got.proxyURL == nil || got.proxyURL.String() != want {
				t.Fatalf("val=%q: proxyURL = %v, want %s", val, got.proxyURL, want)
			}
		}
	})

	t.Run("env closed network false variants disable", func(t *testing.T) {
		for _, val := range []string{"false", "0", "FALSE", "   "} {
			t.Setenv(ClosedNetworkEnv, val)
			t.Setenv(ProxyPortEnv, "")
			t.Setenv(ProxyURLEnv, "")
			got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey})
			if err != nil {
				t.Fatalf("val=%q: resolveConfig = %v", val, err)
			}
			if got.proxyURL != nil {
				t.Fatalf("val=%q: proxyURL = %v, want nil", val, got.proxyURL)
			}
		}
	})

	t.Run("env proxy port and explicit override", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "true")
		t.Setenv(ProxyPortEnv, "  18080  ")
		t.Setenv(ProxyURLEnv, "")
		got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey})
		if err != nil {
			t.Fatalf("resolveConfig = %v", err)
		}
		if got.proxyURL == nil || got.proxyURL.String() != "http://127.0.0.1:18080" {
			t.Fatalf("proxyURL = %v, want http://127.0.0.1:18080", got.proxyURL)
		}

		got, err = resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey, ProxyPort: intPtr(19090)})
		if err != nil {
			t.Fatalf("resolveConfig explicit port = %v", err)
		}
		if got.proxyURL == nil || got.proxyURL.String() != "http://127.0.0.1:19090" {
			t.Fatalf("proxyURL = %v, want http://127.0.0.1:19090", got.proxyURL)
		}
	})

	t.Run("env proxy url implicitly enables proxy", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "")
		t.Setenv(ProxyPortEnv, "")
		t.Setenv(ProxyURLEnv, "  http://wxnet-sidecar:24790/  ")
		got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey})
		if err != nil {
			t.Fatalf("resolveConfig = %v", err)
		}
		if got.proxyURL == nil || got.proxyURL.String() != "http://wxnet-sidecar:24790" {
			t.Fatalf("proxyURL = %v, want http://wxnet-sidecar:24790", got.proxyURL)
		}
	})

	t.Run("explicit ClosedNetwork true honors env WESTYX_PROXY_URL", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "")
		t.Setenv(ProxyPortEnv, "")
		t.Setenv(ProxyURLEnv, "http://wxnet-sidecar:24790")
		got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey, ClosedNetwork: boolPtr(true)})
		if err != nil {
			t.Fatalf("resolveConfig = %v", err)
		}
		if got.proxyURL == nil || got.proxyURL.String() != "http://wxnet-sidecar:24790" {
			t.Fatalf("proxyURL = %v, want http://wxnet-sidecar:24790", got.proxyURL)
		}
	})

	t.Run("explicit ProxyURL overrides env WESTYX_PROXY_URL", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "true")
		t.Setenv(ProxyURLEnv, "http://env-sidecar:24790")
		got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey, ProxyURL: "http://explicit-sidecar:25000"})
		if err != nil {
			t.Fatalf("resolveConfig = %v", err)
		}
		if got.proxyURL == nil || got.proxyURL.String() != "http://explicit-sidecar:25000" {
			t.Fatalf("proxyURL = %v, want http://explicit-sidecar:25000", got.proxyURL)
		}
	})

	t.Run("explicit ClosedNetwork false disables proxy even with env vars set", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "true")
		t.Setenv(ProxyURLEnv, "http://env-sidecar:24790")
		got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey, ClosedNetwork: boolPtr(false)})
		if err != nil {
			t.Fatalf("resolveConfig = %v", err)
		}
		if got.proxyURL != nil {
			t.Fatalf("proxyURL = %v, want nil when ClosedNetwork is explicitly false", got.proxyURL)
		}
	})

	t.Run("explicit ProxyURL with explicit ClosedNetwork false fails closed", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "")
		t.Setenv(ProxyURLEnv, "")
		_, err := resolveConfig(Config{
			BaseURL:       httpsBase,
			APIKey:        hardeningKey,
			ClosedNetwork: boolPtr(false),
			ProxyURL:      "http://wxnet-sidecar:24790",
		})
		if err == nil {
			t.Fatal("expected conflict error when ProxyURL and ClosedNetwork=false are both explicitly set")
		}
	})

	t.Run("CA cert env and explicit override standalone without proxy", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "")
		t.Setenv(ProxyURLEnv, "")
		t.Setenv(CACertEnv, "  /tmp/env-ca.pem  ")
		got, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey})
		if err != nil {
			t.Fatalf("resolveConfig = %v", err)
		}
		if got.proxyURL != nil || got.caCertFile != "/tmp/env-ca.pem" {
			t.Fatalf("got proxyURL=%v caCertFile=%q", got.proxyURL, got.caCertFile)
		}
		got, err = resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey, CACertFile: "  /tmp/cfg-ca.pem  "})
		if err != nil {
			t.Fatalf("resolveConfig override = %v", err)
		}
		if got.caCertFile != "/tmp/cfg-ca.pem" {
			t.Fatalf("caCertFile = %q, want /tmp/cfg-ca.pem", got.caCertFile)
		}
	})

	t.Run("invalid explicit ProxyPort fails closed even when disabled or ProxyURL set", func(t *testing.T) {
		t.Setenv(ProxyPortEnv, "")
		for _, port := range []int{0, -1, 65536} {
			for _, tc := range []Config{
				{BaseURL: httpsBase, APIKey: hardeningKey, ClosedNetwork: boolPtr(false), ProxyPort: intPtr(port)},
				{BaseURL: httpsBase, APIKey: hardeningKey, ProxyURL: "http://sidecar:24790", ProxyPort: intPtr(port)},
			} {
				if _, err := resolveConfig(tc); err == nil {
					t.Errorf("port=%d cfg=%+v: expected error", port, tc)
				}
			}
		}
	})

	t.Run("invalid env WESTYX_PROXY_PORT fails closed even when disabled", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "false")
		for _, raw := range []string{"0", "-5", "65536", "abc", "12.3"} {
			t.Setenv(ProxyPortEnv, raw)
			if _, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey}); err == nil {
				t.Errorf("WESTYX_PROXY_PORT=%q: expected error", raw)
			}
		}
	})

	t.Run("invalid env WESTYX_CLOSED_NETWORK fails closed", func(t *testing.T) {
		t.Setenv(ProxyPortEnv, "")
		t.Setenv(ProxyURLEnv, "")
		for _, raw := range []string{"yes", "2", "maybe"} {
			t.Setenv(ClosedNetworkEnv, raw)
			if _, err := resolveConfig(Config{BaseURL: httpsBase, APIKey: hardeningKey}); err == nil {
				t.Errorf("WESTYX_CLOSED_NETWORK=%q: expected error", raw)
			}
		}
	})

	t.Run("invalid ProxyURL rejected and secrets redacted", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "")
		t.Setenv(ProxyPortEnv, "")
		t.Setenv(ProxyURLEnv, "")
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
			for _, sec := range tt.secrets {
				if strings.Contains(err.Error(), sec) {
					t.Errorf("%s: error %q leaks %q", tt.name, err, sec)
				}
			}
		}
	})

	t.Run("non-https BaseURL with active proxy mode fails closed", func(t *testing.T) {
		t.Setenv(ClosedNetworkEnv, "true")
		t.Setenv(ProxyPortEnv, "")
		t.Setenv(ProxyURLEnv, "")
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
	})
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
