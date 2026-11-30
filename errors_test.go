package nexus

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const disabledBody = `{"error":"environment_disabled"}`

// statusServer answers /v1/sync with a snapshot until refuse is set, then with
// status and body; every other path answers status and body at once.
type statusServer struct {
	*httptest.Server
	refuse    atomic.Bool
	syncCalls atomic.Int32
}

func newStatusServer(t *testing.T, status int, body string) *statusServer {
	t.Helper()
	s := &statusServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == syncPath {
			s.syncCalls.Add(1)
			if !s.refuse.Load() {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(syncBody(`{"greeting":{"value":"hi","source":"service"}}`, "")))
				return
			}
		}
		if r.URL.Path == streamPath && !s.refuse.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestAPIError_EnvironmentDisabled_IsItsOwnSentinel(t *testing.T) {
	t.Parallel()
	srv := newStatusServer(t, http.StatusForbidden, disabledBody)
	client := newHardeningClient(t, srv.Server, nil)
	srv.refuse.Store(true)

	err := client.Sync(context.Background())

	if !errors.Is(err, ErrEnvironmentDisabled) {
		t.Fatalf("errors.Is(err, ErrEnvironmentDisabled) = false: %v", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || apiErr.Code != "environment_disabled" {
		t.Fatalf("APIError = %#v", apiErr)
	}
	if v, _ := client.GetConfig("greeting"); v != "hi" {
		t.Fatalf("the cache must keep serving, got %v", v)
	}
}

func TestAPIError_KeepsStatusAndCode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		status   int
		body     string
		wantCode string
	}{
		{"coded", http.StatusGone, `{"error":"tenant_deleted"}`, "tenant_deleted"},
		{"another 403", http.StatusForbidden, `{"error":"developer_wif_env_not_allowed"}`, "developer_wif_env_not_allowed"},
		{"html", http.StatusBadGateway, `<html>bad gateway</html>`, ""},
		{"empty", http.StatusBadGateway, ``, ""},
		{"non-string code", http.StatusBadGateway, `{"error":42}`, ""},
		{"array", http.StatusBadGateway, `["error"]`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newStatusServer(t, tt.status, tt.body)
			client := newHardeningClient(t, srv.Server, nil)
			srv.refuse.Store(true)

			err := client.Sync(context.Background())

			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("want *APIError, got %v", err)
			}
			if apiErr.StatusCode != tt.status || apiErr.Code != tt.wantCode {
				t.Fatalf("APIError = %#v", apiErr)
			}
			if errors.Is(err, ErrEnvironmentDisabled) {
				t.Fatal("only 403 environment_disabled is ErrEnvironmentDisabled")
			}
			if strings.Contains(err.Error(), "<html>") {
				t.Fatalf("the message must not carry the body: %v", err)
			}
		})
	}
}

func TestEnvironmentDisabled_HoldsTheBackgroundRefresh(t *testing.T) {
	t.Parallel()
	srv := newStatusServer(t, http.StatusForbidden, disabledBody)
	client := newHardeningClient(t, srv.Server, func(cfg *Config) {
		cfg.TTL = 50 * time.Millisecond
		cfg.testBillingRetryInterval = 400 * time.Millisecond
	})
	srv.refuse.Store(true)
	if err := client.Sync(context.Background()); !errors.Is(err, ErrEnvironmentDisabled) {
		t.Fatalf("setup: %v", err)
	}
	after := srv.syncCalls.Load()

	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		_, _ = client.GetConfig("greeting")
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.syncCalls.Load(); got != after {
		t.Fatalf("%d background syncs ran while the environment was switched off", got-after)
	}

	srv.refuse.Store(false)
	deadline = time.Now().Add(2 * time.Second)
	for srv.syncCalls.Load() == after && time.Now().Before(deadline) {
		_, _ = client.GetConfig("greeting")
		time.Sleep(20 * time.Millisecond)
	}
	if srv.syncCalls.Load() == after {
		t.Fatal("the refresh must resume once the hold has passed")
	}
}

func TestEnvironmentDisabled_EvaluateABIsNotTheAddOnError(t *testing.T) {
	t.Parallel()
	disabled := newStatusServer(t, http.StatusForbidden, disabledBody)
	client := newHardeningClient(t, disabled.Server, nil)
	if _, err := client.EvaluateAB(context.Background(), []string{"f"}, "u", nil); !errors.Is(err, ErrEnvironmentDisabled) || errors.Is(err, ErrABAddonNotAvailable) {
		t.Fatalf("environment_disabled: %v", err)
	}

	addon := newStatusServer(t, http.StatusForbidden, `{"error":"ab_testing add-on not active"}`)
	client = newHardeningClient(t, addon.Server, nil)
	if _, err := client.EvaluateAB(context.Background(), []string{"f"}, "u", nil); !errors.Is(err, ErrABAddonNotAvailable) {
		t.Fatalf("add-on 403: %v", err)
	}

	// Only the backend's add-on code means the add-on: any other 403 is an APIError.
	other := newStatusServer(t, http.StatusForbidden, `{"error":"developer_wif_env_not_allowed"}`)
	client = newHardeningClient(t, other.Server, nil)
	var apiErr *APIError
	if _, err := client.EvaluateAB(context.Background(), []string{"f"}, "u", nil); errors.Is(err, ErrABAddonNotAvailable) || !errors.As(err, &apiErr) {
		t.Fatalf("other 403: %v", err)
	}
}

func TestEnvironmentDisabled_WritesCarryTheCode(t *testing.T) {
	t.Parallel()
	srv := newStatusServer(t, http.StatusForbidden, disabledBody)
	client := newHardeningClient(t, srv.Server, nil)

	if err := client.SetSecret(context.Background(), "k", "v"); !errors.Is(err, ErrEnvironmentDisabled) {
		t.Fatalf("SetSecret: %v", err)
	}
}

func TestEnvironmentDisabled_TokenExchangeKeepsBothSentinels(t *testing.T) {
	t.Parallel()
	srv := newStatusServer(t, http.StatusForbidden, disabledBody)
	srv.refuse.Store(true)

	_, err := NewClient(context.Background(), Config{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		WIF: &WIFConfig{Enabled: true, TokenSource: func(context.Context) (string, error) {
			return "oidc", nil
		}},
	})

	if !errors.Is(err, ErrEnvironmentDisabled) || !errors.Is(err, ErrWIFTokenExchangeFailed) {
		t.Fatalf("want both ErrEnvironmentDisabled and ErrWIFTokenExchangeFailed: %v", err)
	}
}

func TestEnvironmentDisabled_StreamHoldsWithoutAStrike(t *testing.T) {
	t.Parallel()
	var reasons []string
	c := &Client{observer: recordingFallback{&reasons}}
	c.log, c.streamLog, c.wifLog = discardLogger(), discardLogger(), discardLogger()
	rec := httptest.NewRecorder()
	rec.WriteHeader(http.StatusForbidden)
	_, _ = rec.WriteString(disabledBody)

	err := c.classifyStreamStatus(rec.Result())

	if !errors.Is(err, ErrEnvironmentDisabled) || c.HaltReason() != HaltEnvironmentDisabled {
		t.Fatalf("want an environment-disabled hold, got %v (halt %q)", err, c.HaltReason())
	}
	if len(reasons) != 1 || reasons[0] != FallbackReasonEnvironmentDisabled {
		t.Fatalf("observer reasons = %v", reasons)
	}
}

type recordingFallback struct {
	reasons *[]string
}

func (recordingFallback) OnConnected()                    {}
func (recordingFallback) OnDisconnected(error)            {}
func (recordingFallback) OnEvent(string)                  {}
func (recordingFallback) OnReconnectAttempt(int)          {}
func (r recordingFallback) OnFallback(reason string)      { *r.reasons = append(*r.reasons, reason) }
func (recordingFallback) OnQuarantined(string, time.Time) {}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }
