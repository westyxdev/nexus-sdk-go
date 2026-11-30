package nexus

// Regression tests for the findings of the agy code review, round 1.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A consumer TokenSource that panics must not wedge every later renewal.
func TestSession_PanickingTokenSourceDoesNotWedgeRenewal(t *testing.T) {
	t.Parallel()
	ws := newWIFServer(t)
	var calls atomic.Int64
	c := wifClient(t, ws, func(cfg *Config) {
		cfg.WIF.TokenSource = func(context.Context) (string, error) {
			if calls.Add(1) == 2 {
				panic("the consumer's token source")
			}
			return "h.p.s", nil
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.refreshSession(ctx, true); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a panicking token source gave %v, want an error at once", err)
	}
	c.sessionMu.Lock()
	c.lastForced = time.Time{}
	c.sessionMu.Unlock()
	if err := c.refreshSession(ctx, true); err != nil {
		t.Fatalf("the renewal after the panic = %v: the flight is wedged", err)
	}
}

// Explicit calls after Close are refused without a request.
func TestExplicitCallsAfterCloseReturnErrClosed(t *testing.T) {
	t.Parallel()
	srv := newScriptedServer(t, func(string, int) (reply, bool) { return reply{}, false })
	c := heldClient(t, srv, newFakeClock())
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	before := srv.count("/v1/flags/evaluate-ab") + srv.count("/v1/secrets") + srv.count("/v1/secrets/k")
	ctx := t.Context()
	_, abErr := c.EvaluateAB(ctx, []string{"f"}, "u", nil)
	for name, err := range map[string]error{
		"EvaluateAB": abErr, "SetSecret": c.SetSecret(ctx, "k", "v"),
		"DeleteSecret": c.DeleteSecret(ctx, "k"), "DeleteSecretVersion": c.DeleteSecretVersion(ctx, "k", 1),
	} {
		if !errors.Is(err, ErrClosed) {
			t.Errorf("%s after Close = %v, want ErrClosed", name, err)
		}
	}
	if after := srv.count("/v1/flags/evaluate-ab") + srv.count("/v1/secrets") + srv.count("/v1/secrets/k"); after != before {
		t.Fatalf("%d requests sent after Close", after-before)
	}
}

// A directory replaced by a symlink to one holding the very file names the client
// published is not trusted: nothing stays published there.
func TestFileSecret_SymlinkedDirectoryWithTheSameNamesRefused(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	srv := fileSecretServerWith304(t, true)
	c := newHardeningClient(t, srv, nil)
	path, _ := c.GetSecretFilePath("tls.key")
	dir := clientDir(c)
	decoy := t.TempDir()
	if err := os.WriteFile(filepath.Join(decoy, filepath.Base(path)), []byte("PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	if err := c.Sync(t.Context()); err != nil { // a 304: no value changed
		t.Fatal(err)
	}
	got, ok := c.GetSecretFilePath("tls.key")
	if !ok || strings.HasPrefix(got, dir+string(filepath.Separator)) {
		t.Fatalf("the published path %q still points into the symlinked directory", got)
	}
	if b, _ := os.ReadFile(filepath.Join(decoy, filepath.Base(path))); string(b) != "PEM" {
		t.Fatal("a file in the symlink target was modified or removed")
	}
}

// A renewal the stream asks for is background work: no exchange during a hold.
func TestAuthExpiring_HeldDuringAHold(t *testing.T) {
	t.Parallel()
	ws := newWIFServer(t)
	c := wifClient(t, ws, nil)
	waitFor(t, func() bool { return ws.streams.Load() == 1 })
	c.holds.record(HaltQuarantined, c.clock().Add(time.Hour), "brute_force")
	before := ws.exchanges.Load()
	ws.events <- "auth_expiring"
	time.Sleep(200 * time.Millisecond)
	if n := ws.exchanges.Load() - before; n != 0 {
		t.Fatalf("%d token exchanges sent during a quarantine", n)
	}
}

// A failed construction returns only after every goroutine it started has ended,
// even one stuck in a consumer callback that ignores its context.
func TestNewClient_FailedConstructionWaitsForItsWorkers(t *testing.T) {
	before := goroutineSnapshot()
	ws := newWIFServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := NewClient(ctx, Config{BaseURL: ws.URL, WIF: &WIFConfig{Enabled: true,
		TokenSource: func(context.Context) (string, error) {
			time.Sleep(300 * time.Millisecond) // ignores its context
			return "h.p.s", nil
		}}})
	if err == nil {
		t.Fatal("construction succeeded")
	}
	if left := newGoroutines(before, namesThisPackage); len(left) != 0 {
		t.Fatalf("NewClient returned with %d of its goroutines still running:\n%s", len(left), left[0])
	}
}

// countingTransport answers metadata probes and counts CloseIdleConnections.
type countingTransport struct{ closed atomic.Int64 }

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.Contains(r.URL.Host, "169.254.169.254") {
		return textResponse(http.StatusOK, "{}"), nil
	}
	return nil, fmt.Errorf("unreachable")
}
func (c *countingTransport) CloseIdleConnections() { c.closed.Add(1) }

// Auto-detection that finds Azure IMDS but cannot use it releases the metadata
// client's connections.
func TestAutoDetect_AzureFailureReleasesMetadataConnections(t *testing.T) {
	t.Setenv(awsTokenEnv, "")
	t.Setenv(azureFederatedTokenEnv, "")
	if _, err := os.Stat(k8sTokenPath); err == nil {
		t.Skip("running inside Kubernetes")
	}
	tr := &countingTransport{}
	meta := &http.Client{Transport: tr}
	_, err := autoDetectWIFSource(context.Background(), &WIFConfig{Enabled: true, Audience: "https://management.azure.com"},
		defaultWIFAudience, ExchangeTarget{ServerID: "h"}, t.TempDir(), meta, discardLogger())
	if err == nil {
		t.Fatal("an unusable Azure audience was accepted")
	}
	if tr.closed.Load() == 0 {
		t.Fatal("the metadata client's idle connections were left open")
	}
}
