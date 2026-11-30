package nexus_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

// newABMockServer returns a mock server that serves /v1/sync (so NewClient
// succeeds) and /v1/flags/evaluate-ab with a configurable handler.
func newABMockServer(t *testing.T, abHandler http.HandlerFunc) *httptest.Server {
	t.Helper()

	var count atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.Header().Set("ETag", `"ab-etag"`)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(skPayload)
	})
	mux.HandleFunc("/v1/flags/evaluate-ab", abHandler)

	return httptest.NewServer(mux)
}

// abRequest mirrors the JSON body the SDK posts to /v1/flags/evaluate-ab.
type abRequest struct {
	Keys   []string `json:"keys"`
	UserID string   `json:"user_id"`
	// map[string]string, not map[string]any: the service accepts only string
	// attribute values, so decoding into anything wider here would let a
	// regression that ships a number pass unnoticed.
	Attributes map[string]string `json:"attributes"`
}

// assertABRequestShape checks the transport-level contract of an evaluate-ab call:
// method, auth header, content type, and the decoded body. Split out of the test so the
// test itself reads as arrange-act-assert rather than as one long handler.
func assertABRequestShape(t *testing.T, r *http.Request) {
	t.Helper()

	if r.Method != http.MethodPost {
		t.Errorf("expected POST, got %s", r.Method)
	}
	if r.Header.Get("X-Nexus-API-Key") != testSKKey {
		t.Errorf("expected X-Nexus-API-Key header to be set, got %q", r.Header.Get("X-Nexus-API-Key"))
	}
	if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("expected JSON Content-Type, got %q", ct)
	}

	body, _ := io.ReadAll(r.Body)
	var req abRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Errorf("malformed JSON request body: %v", err)
		return
	}
	if len(req.Keys) != 2 || req.Keys[0] != "checkout-v2" || req.Keys[1] != "dark-mode" {
		t.Errorf("unexpected keys: %v", req.Keys)
	}
	if req.UserID != "user-abc" {
		t.Errorf("unexpected user_id: %s", req.UserID)
	}
	if req.Attributes["plan"] != "pro" || req.Attributes["country"] != "HU" {
		t.Errorf("unexpected attributes: %v", req.Attributes)
	}
}

func TestEvaluateAB_Success_ReturnsResultsMap(t *testing.T) {
	t.Parallel()
	srv := newABMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		assertABRequestShape(t, r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"results": {"checkout-v2": true, "dark-mode": false}}`)
	})
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	results, err := client.EvaluateAB(
		context.Background(),
		[]string{"checkout-v2", "dark-mode"},
		"user-abc",
		map[string]string{"plan": "pro", "country": "HU"},
	)
	if err != nil {
		t.Fatalf("EvaluateAB returned error: %v", err)
	}
	if got := results["checkout-v2"]; !got {
		t.Errorf("checkout-v2: expected true, got %v", got)
	}
	if got := results["dark-mode"]; got {
		t.Errorf("dark-mode: expected false, got %v", got)
	}
}

func TestEvaluateAB_403_ReturnsErrABAddonNotAvailable(t *testing.T) {
	t.Parallel()
	srv := newABMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"ab_testing add-on not active"}`)
	})
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	_, err = client.EvaluateAB(
		context.Background(),
		[]string{"checkout-v2"},
		"user-abc",
		nil,
	)
	if !errors.Is(err, nexus.ErrABAddonNotAvailable) {
		t.Fatalf("expected ErrABAddonNotAvailable, got %v", err)
	}
}

func TestEvaluateAB_401_ReturnsUnauthorized(t *testing.T) {
	t.Parallel()
	srv := newABMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
	})
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	_, err = client.EvaluateAB(
		context.Background(),
		[]string{"checkout-v2"},
		"user-abc",
		nil,
	)
	if !errors.Is(err, nexus.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
}

func TestEvaluateAB_500_ReturnsError(t *testing.T) {
	t.Parallel()
	srv := newABMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
	})
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	_, err = client.EvaluateAB(
		context.Background(),
		[]string{"checkout-v2"},
		"user-abc",
		nil,
	)
	if err == nil {
		t.Fatal("expected error for 500 response, got nil")
	}
	if errors.Is(err, nexus.ErrABAddonNotAvailable) {
		t.Errorf("500 must not be classified as add-on not available")
	}
}

func TestEvaluateAB_NilAttributes_SendsEmptyObject(t *testing.T) {
	t.Parallel()
	srv := newABMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Keys       []string          `json:"keys"`
			UserID     string            `json:"user_id"`
			Attributes map[string]string `json:"attributes"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("decode: %v", err)
		}
		// Attributes must not be omitted - server expects the key to exist.
		if !strings.Contains(string(body), `"attributes"`) {
			t.Errorf("attributes field must always be present in body, got: %s", body)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"results": {"x": true}}`)
	})
	defer srv.Close()

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	_, err := client.EvaluateAB(context.Background(), []string{"x"}, "u", nil)
	if err != nil {
		t.Fatalf("EvaluateAB returned error: %v", err)
	}
}
