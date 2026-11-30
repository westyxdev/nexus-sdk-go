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
