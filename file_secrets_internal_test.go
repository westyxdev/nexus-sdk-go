package nexus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rotatingServer serves the file-type secret tls.key with the value values(n) on the
// n-th sync and holds the stream open.
func rotatingServer(t *testing.T, value func(n int) string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var n atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		v := value(int(n.Add(1)))
		b := fmt.Sprintf(`{"tls.key":{"value":%q,"version":1,"type":"file"}}`, v)
		_, _ = w.Write([]byte(syncBody("", b)))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &n
}

func clientDir(c *Client) string {
	c.fileMu.Lock()
	defer c.fileMu.Unlock()
	return c.fileDir
}

// A subscriber notified of a sync sees the file of a secret that sync delivered.
func TestFileSecret_VisibleInsideSubscribe(t *testing.T) {
	t.Parallel()
	srv, _ := rotatingServer(t, func(n int) string { return fmt.Sprintf("PEM-%d", n) })
	c := newHardeningClient(t, srv, nil)
	got := make(chan string, 1)
	c.Subscribe(func() {
		path, ok := c.GetSecretFilePath("tls.key")
		if !ok {
			got <- "(no path)"
			return
		}
		b, err := os.ReadFile(path)
		if err != nil {
			got <- err.Error()
			return
		}
		got <- string(b)
	})
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if v := <-got; v != "PEM-2" {
		t.Fatalf("inside the subscriber the file holds %q, want PEM-2", v)
	}
}

// A reader racing rotations never reads an empty or mixed value.
func TestFileSecret_RotationKeepsPathAndSnapshotConsistent(t *testing.T) {
	t.Parallel()
	srv, _ := rotatingServer(t, func(n int) string { return strings.Repeat(fmt.Sprintf("v%03d|", n), 200) })
	c := newHardeningClient(t, srv, nil)
	stop := make(chan struct{})
	var bad atomic.Int64
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			path, ok := c.GetSecretFilePath("tls.key")
			if !ok {
				bad.Add(1)
				continue
			}
			b, err := os.ReadFile(path)
			if errors.Is(err, fs.ErrNotExist) {
				continue // superseded between the lookup and the read: never partial
			}
			if err != nil || len(b) != 1000 || strings.Count(string(b), string(b[:5])) != 200 {
				bad.Add(1)
			}
		}
	})
	for range 200 {
		if err := c.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("%d reads saw a missing path or a partial/mixed value", n)
	}
}

// A write that fails half-way leaves nothing behind, and the previous file stays
// published.
func TestFileSecret_ReaderNeverSeesPartialContent(t *testing.T) {
	t.Parallel()
	srv, _ := rotatingServer(t, func(n int) string { return fmt.Sprintf("PEM-%d", n) })
	c := newHardeningClient(t, srv, nil)
	before, ok := c.GetSecretFilePath("tls.key")
	if !ok {
		t.Fatal("no initial path")
	}
	c.writeSecretHook = func(f *os.File, b []byte) error {
		_, _ = f.Write(b[:len(b)/2])
		return errors.New("disk full")
	}
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(clientDir(c))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("%d files in the secret directory after a failed write, want only the previous one", len(entries))
	}
	if after, _ := c.GetSecretFilePath("tls.key"); after != before {
		t.Fatalf("the published path changed to %q after a failed write", after)
	}
	if b, _ := os.ReadFile(before); string(b) != "PEM-1" {
		t.Fatalf("the previous file holds %q", b)
	}
}

// Neither the value nor the key leaves a digest on disk, and no log record names
// the file.
func TestFileSecret_NameCarriesNoValueDigest(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	srv, _ := rotatingServer(t, func(int) string { return "hunter2" })
	c := newHardeningClient(t, srv, func(cfg *Config) {
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	path, ok := c.GetSecretFilePath("tls.key")
	if !ok {
		t.Fatal("no path")
	}
	name := filepath.Base(path)
	for _, s := range []string{"hunter2", "tls.key"} {
		sum := sha256.Sum256([]byte(s))
		digest := hex.EncodeToString(sum[:])
		for i := 0; i+8 <= len(digest); i++ {
			if strings.Contains(name, digest[i:i+8]) {
				t.Fatalf("file name %q carries part of sha256(%q)", name, s)
			}
		}
	}
	if strings.Contains(logs.String(), name) {
		t.Fatal("a log record names the secret file")
	}
}

// #295: a temp cleaner that removes the directory, or one file, between syncs.
func TestFileSecret_DirectoryRecreatedAfterCleaner(t *testing.T) {
	t.Parallel()
	for _, notModified := range []bool{false, true} {
		t.Run(fmt.Sprintf("304=%v", notModified), func(t *testing.T) {
			t.Parallel()
			srv := fileSecretServerWith304(t, notModified)
			c := newHardeningClient(t, srv, nil)
			first := clientDir(c)
			if err := os.RemoveAll(first); err != nil {
				t.Fatal(err)
			}
			if err := c.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			assertReadableSecretFile(t, c, "PEM")
		})
	}
}

func TestFileSecret_FileRecreatedOn304(t *testing.T) {
	t.Parallel()
	srv := fileSecretServerWith304(t, true)
	c := newHardeningClient(t, srv, nil)
	path, _ := c.GetSecretFilePath("tls.key")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertReadableSecretFile(t, c, "PEM")
}

// A directory replaced by a symlink is not written through; a new private directory
// takes its place.
func TestFileSecret_SymlinkedDirectoryRefused(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	srv := fileSecretServerWith304(t, false)
	c := newHardeningClient(t, srv, nil)
	dir := clientDir(c)
	decoy := t.TempDir()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	if err := c.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(decoy); len(entries) != 0 {
		t.Fatalf("%d files were written through the symlinked directory", len(entries))
	}
	if clientDir(c) == dir {
		t.Fatal("the client kept the symlinked directory")
	}
	assertReadableSecretFile(t, c, "PEM")
}

// X15: files are 0600 by stat, the directory 0700, and anything else planted in the
// directory is neither modified nor followed.
func TestFileSecret_PlantedEntriesAreNeitherModifiedNorFollowed(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	srv, _ := rotatingServer(t, func(n int) string { return fmt.Sprintf("PEM-%d", n) })
	c := newHardeningClient(t, srv, nil)
	dir := clientDir(c)
	planted := filepath.Join(dir, "nexus-planted")
	if err := os.WriteFile(planted, []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(t.TempDir(), "decoy")
	if err := os.WriteFile(decoy, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, filepath.Join(dir, "nexus-link")); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err := c.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(planted); string(b) != "other" {
		t.Fatalf("the planted file was modified: %q", b)
	}
	if b, _ := os.ReadFile(decoy); string(b) != "untouched" {
		t.Fatalf("the symlink target was written: %q", b)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %04o", fi.Mode().Perm())
	}
	path, _ := c.GetSecretFilePath("tls.key")
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %04o", fi.Mode().Perm())
	}
}

// An explicit Sync that passed its closed check before Close cannot leave a
// directory behind after Close returns.
func TestSync_ExplicitSyncRacingCloseLeavesNoDirectory(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	release := make(chan struct{})
	var n atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) == 1 {
			_, _ = w.Write([]byte(syncBody("", "")))
			return
		}
		<-release
		_, _ = w.Write([]byte(syncBody("", `{"tls.key":{"value":"PEM","version":1,"type":"file"}}`)))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Sync(t.Context()) }()
	waitFor(t, func() bool { return n.Load() == 2 })
	closed := make(chan struct{})
	go func() { _ = c.Close(); close(closed) }()
	time.Sleep(20 * time.Millisecond)
	close(release)
	<-closed
	<-done
	time.Sleep(20 * time.Millisecond)
	entries, _ := os.ReadDir(tmp)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "nexus-secrets-") {
			t.Fatalf("a secret directory %q survived Close", e.Name())
		}
	}
}

func fileSecretServerWith304(t *testing.T, notModified bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		if notModified && r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, syncBody("", `{"tls.key":{"value":"PEM","version":1,"type":"file"}}`))
	})
	mux.HandleFunc("/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func assertReadableSecretFile(t *testing.T, c *Client, want string) {
	t.Helper()
	path, ok := c.GetSecretFilePath("tls.key")
	if !ok {
		t.Fatal("no path after the sync")
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != want {
		t.Fatalf("file %q: %q, %v", path, b, err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		di, _ := os.Stat(filepath.Dir(path))
		if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
			t.Fatalf("modes file %04o dir %04o", fi.Mode().Perm(), di.Mode().Perm())
		}
	}
}
