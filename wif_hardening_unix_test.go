//go:build unix

package nexus

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The kubelet's projected layout, a FIFO and a device at a token path.
func TestReadTokenFile_Unix(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// The kubelet's projected layout: token -> ..data/token -> ..<timestamp>/token.
	stamp := filepath.Join(dir, "..2026_11_26")
	if err := os.Mkdir(stamp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stamp, "token"), []byte("projected"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(stamp, filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "projected")
	if err := os.Symlink(filepath.Join("..data", "token"), link); err != nil {
		t.Fatal(err)
	}
	if got, err := readTokenFile(link, maxTokenFileBytes); err != nil || got != "projected" {
		t.Fatalf("projected symlink: %q, %v", got, err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := readTokenFile(fifo, maxTokenFileBytes); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was read as a token")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
	if _, err := os.Stat("/dev/zero"); err == nil {
		if _, err := readTokenFile("/dev/zero", maxTokenFileBytes); err == nil {
			t.Fatal("/dev/zero was read as a token")
		}
	}
}

// A FIFO at the CLI's credentials path is refused at once instead of blocking
// NewClient on an open that waits for a writer.
func TestReadDevCredentials_RefusesFIFO(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), devCredentialsDirName)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, devCredentialsFileName)
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := readDevCredentials(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was read as the credentials file")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("opening a FIFO at the credentials path blocked")
	}
}
