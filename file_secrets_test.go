package nexus_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// payloadWithFileSecret builds a /sync response containing one text-secret
// and one file-secret. The file-secret's value is the verbatim content that
// the SDK should write to disk.
func payloadWithFileSecret(fileValue string) map[string]any {
	return map[string]any{
		"synced_at": "2026-05-10T09:00:00Z",
		"key_type":  "sk",
		"configs":   map[string]any{},
		"secrets": map[string]any{
			"plain.secret": map[string]any{
				"value":   "shhh",
				"version": 1,
				"type":    "text",
				"source":  "service",
			},
			"tls.cert": map[string]any{
				"value":   fileValue,
				"version": 1,
				"type":    "file",
				"source":  "service",
			},
		},
		"flags": map[string]any{},
	}
}

// newFileSecretMockServer serves /sync with a payload whose tls.cert value is
// taken from the supplied atomic pointer, so tests can mutate it between syncs.
func newFileSecretMockServer(t *testing.T, fileValue *atomic.Value) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		v, _ := fileValue.Load().(string)
		// Don't honour If-None-Match here - tests want fresh payloads.
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payloadWithFileSecret(v))
	})
	return httptest.NewServer(mux)
}

func TestGetSecretFilePath_FileType_WritesTempFileAndReturnsPath(t *testing.T) {
	t.Parallel()
	var fileValue atomic.Value
	fileValue.Store("-----BEGIN CERTIFICATE-----\nABC123\n-----END CERTIFICATE-----\n")

	srv := newFileSecretMockServer(t, &fileValue)
	defer srv.Close()

	client, err := newTestClient(t, testSKKey, 60*time.Second, srv)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	path, ok := client.GetSecretFilePath("tls.cert")
	if !ok {
		t.Fatal("expected GetSecretFilePath to return ok=true for file-type secret")
	}
	if path == "" {
		t.Fatal("expected non-empty file path")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading temp file %q: %v", path, err)
	}
	if string(got) != fileValue.Load().(string) {
		t.Errorf("file contents mismatch: got %q", string(got))
	}
	if base := filepath.Base(filepath.Dir(path)); !strings.HasPrefix(base, "nexus-secrets-") {
		t.Errorf("expected the file to sit in the client's own nexus-secrets- directory, got %q", path)
	}
}

func TestGetSecretFilePath_TextType_ReturnsFalse(t *testing.T) {
	t.Parallel()
	var fileValue atomic.Value
	fileValue.Store("certbody")

	srv := newFileSecretMockServer(t, &fileValue)
	defer srv.Close()

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)
	defer client.Close()

	if _, ok := client.GetSecretFilePath("plain.secret"); ok {
		t.Error("expected GetSecretFilePath to return ok=false for text-type secret")
	}
}

func TestGetSecretFilePath_MissingKey_ReturnsFalse(t *testing.T) {
	t.Parallel()
	var fileValue atomic.Value
	fileValue.Store("certbody")

	srv := newFileSecretMockServer(t, &fileValue)
	defer srv.Close()

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)
	defer client.Close()

	if _, ok := client.GetSecretFilePath("nonexistent"); ok {
		t.Error("expected GetSecretFilePath to return ok=false for missing key")
	}
}

func TestGetSecret_FileType_StillReturnsRawValue(t *testing.T) {
	t.Parallel()
	var fileValue atomic.Value
	fileValue.Store("certbody-xyz")

	srv := newFileSecretMockServer(t, &fileValue)
	defer srv.Close()

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)
	defer client.Close()

	val, err := client.GetSecret("tls.cert")
	if err != nil {
		t.Fatalf("GetSecret(file-type): %v", err)
	}
	if val != "certbody-xyz" {
		t.Errorf("expected raw value, got %q", val)
	}
}

func TestFileSecret_Resync_RewritesFile_WhenValueChanges(t *testing.T) {
	t.Parallel()
	var fileValue atomic.Value
	fileValue.Store("first-version")

	srv := newFileSecretMockServer(t, &fileValue)
	defer srv.Close()

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)
	defer client.Close()

	pathBefore, ok := client.GetSecretFilePath("tls.cert")
	if !ok {
		t.Fatal("expected file path after initial sync")
	}

	// Change the upstream value and force a re-sync.
	fileValue.Store("second-version")
	if err := client.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	pathAfter, ok := client.GetSecretFilePath("tls.cert")
	if !ok {
		t.Fatal("expected file path after re-sync")
	}

	got, err := os.ReadFile(pathAfter)
	if err != nil {
		t.Fatalf("reading file: %v", err)
	}
	if string(got) != "second-version" {
		t.Errorf("expected file to contain new value, got %q", string(got))
	}

	// Different content → different hash → different path. Previous file path
	// should be cleaned up so callers can't accidentally read stale data.
	if pathBefore == pathAfter {
		t.Errorf("expected path to change when value changes, got same path %q", pathBefore)
	}
	if _, err := os.Stat(pathBefore); !os.IsNotExist(err) {
		t.Errorf("expected previous file %q to be removed after value change, stat err=%v", pathBefore, err)
	}
}

func TestFileSecret_Resync_NoChange_PathStable(t *testing.T) {
	t.Parallel()
	var fileValue atomic.Value
	fileValue.Store("stable-value")

	srv := newFileSecretMockServer(t, &fileValue)
	defer srv.Close()

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)
	defer client.Close()

	pathBefore, _ := client.GetSecretFilePath("tls.cert")

	if err := client.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	pathAfter, _ := client.GetSecretFilePath("tls.cert")

	if pathBefore != pathAfter {
		t.Errorf("expected stable path when value unchanged, got %q → %q", pathBefore, pathAfter)
	}
	if _, err := os.Stat(pathAfter); err != nil {
		t.Errorf("expected file %q to still exist, got %v", pathAfter, err)
	}
}

func TestClose_CleansUpFileSecrets(t *testing.T) {
	t.Parallel()
	var fileValue atomic.Value
	fileValue.Store("doomed-cert")

	srv := newFileSecretMockServer(t, &fileValue)
	defer srv.Close()

	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	path, ok := client.GetSecretFilePath("tls.cert")
	if !ok {
		t.Fatal("expected file path")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected file to exist before Close, got %v", err)
	}

	if err := client.Close(); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("expected file %q to be removed after Close, stat err=%v", path, err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Errorf("expected the secret directory of %q to be removed after Close, stat err=%v", path, err)
	}
}
