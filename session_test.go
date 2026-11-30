package nexus

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// refreshServer answers the token exchange with exchangeStatus and records the
// credential every /v1/sync request carried.
type refreshServer struct {
	*httptest.Server
	exchangeStatus atomic.Int32
	mu             sync.Mutex
	syncAuth       []string
}

func newRefreshServer(t *testing.T) *refreshServer {
	t.Helper()
	s := &refreshServer{}
	s.exchangeStatus.Store(http.StatusOK)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token-exchange":
			status := int(s.exchangeStatus.Load())
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			if status == http.StatusOK {
				_, _ = w.Write([]byte(`{"session_token":"jwt-1","token_type":"Bearer","expires_in":3600,"service_kind":"backend"}`))
			}
		case syncPath:
			s.mu.Lock()
			auth := r.Header.Get(headerAuth)
			if auth == "" {
				auth = "key:" + r.Header.Get(headerAPIKey)
			}
			s.syncAuth = append(s.syncAuth, auth)
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(syncBody(`{}`, "")))
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *refreshServer) lastSyncAuth() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.syncAuth[len(s.syncAuth)-1]
}

func newWIFClient(t *testing.T, srv *refreshServer, apiKey string, source TokenSourceFunc) *Client {
	t.Helper()
	c, err := NewClient(context.Background(), Config{
		BaseURL:    srv.URL,
		APIKey:     apiKey,
		HTTPClient: srv.Client(),
		Logger:     discardLogger(),
		WIF:        &WIFConfig{Enabled: true, TokenSource: source},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func oidc(context.Context) (string, error) { return "oidc", nil }

// setSessionExpiry moves the held session's expiry relative to now.
// setSessionExpiry makes the held session an hour-long one that ends in `in`.
func setSessionExpiry(c *Client, in time.Duration) {
	c.sessionMu.Lock()
	c.session.expires = time.Now().Add(in)
	c.session.issued = c.session.expires.Add(-time.Hour)
	c.sessionMu.Unlock()
}

func TestFailedRefresh_AValidSessionKeepsServing(t *testing.T) {
	t.Parallel()
	srv := newRefreshServer(t)
	c := newWIFClient(t, srv, "", oidc)
	srv.exchangeStatus.Store(http.StatusInternalServerError)
	setSessionExpiry(c, 30*time.Second) // inside the refresh window, still valid

	if err := c.Sync(context.Background()); err != nil {
		t.Fatalf("a valid session must carry the request: %v", err)
	}
	if got := srv.lastSyncAuth(); got != "Bearer jwt-1" {
		t.Fatalf("Authorization = %q", got)
	}
}

func TestFailedRefresh_AnExpiredSessionIsErrSessionExpired(t *testing.T) {
	t.Parallel()
	srv := newRefreshServer(t)
	c := newWIFClient(t, srv, "", oidc)
	srv.exchangeStatus.Store(http.StatusInternalServerError)
	setSessionExpiry(c, -time.Second)

	err := c.Sync(context.Background())

	if !errors.Is(err, ErrSessionExpired) || !errors.Is(err, ErrWIFTokenExchangeFailed) {
		t.Fatalf("want ErrSessionExpired wrapping the exchange failure, got %v", err)
	}
}

func TestFailedRefresh_AnExpiredSessionFallsBackToTheAPIKey(t *testing.T) {
	t.Parallel()
	srv := newRefreshServer(t)
	c := newWIFClient(t, srv, "wxs_fallback", oidc)
	srv.exchangeStatus.Store(http.StatusInternalServerError)
	setSessionExpiry(c, -time.Second)

	if err := c.Sync(context.Background()); err != nil {
		t.Fatalf("the API key must carry the request: %v", err)
	}
	if got := srv.lastSyncAuth(); got != "key:wxs_fallback" {
		t.Fatalf("an expired session must not be sent, got %q", got)
	}
}

func TestFailedRefresh_AGoneCredentialFailsClosed(t *testing.T) {
	t.Parallel()
	srv := newRefreshServer(t)
	var gone atomic.Bool
	c := newWIFClient(t, srv, "", func(context.Context) (string, error) {
		if gone.Load() {
			return "", ErrWIFNotConfigured
		}
		return "oidc", nil
	})
	gone.Store(true)
	setSessionExpiry(c, 30*time.Second)
	before := len(srv.syncAuth)

	err := c.Sync(context.Background())

	if !errors.Is(err, ErrWIFNotConfigured) || errors.Is(err, ErrSessionExpired) {
		t.Fatalf("want ErrWIFNotConfigured alone, got %v", err)
	}
	if len(srv.syncAuth) != before {
		t.Fatal("no request may go out once the credential is gone")
	}
}
