package nexus

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// GetSecretFilePath returns the temp-file path that holds the value of a
// file-type secret. The boolean is false when:
//
//   - The key does not exist in the cache.
//   - The secret's Type is "text" (or empty / non-"file").
//   - The client uses a public (wxp_) key - secrets are not delivered.
//   - The service kind is "frontend" - secrets are not allowed there.
//
// The returned path lives in a 0700 directory private to this client, created
// under the system temp directory on the first file-type secret; the file is 0600
// and its name is random. The path changes whenever the value changes, and is
// visible together with the sync that delivered it - a Subscribe callback already
// sees it. The directory and everything in it are removed on Close; if a temp
// cleaner removes them earlier, the next sync re-creates them.
//
// Unlike GetSecret, GetSecretFilePath never returns an error; callers who
// need finer-grained reasoning should use GetSecret first to surface
// ErrPublicKeyRestricted / ErrServiceKindMismatch.
func (c *Client) GetSecretFilePath(key string) (string, bool) {
	if c.secretGuard() != nil {
		return "", false
	}
	c.ensureFresh()

	c.mu.RLock()
	entry, ok := c.snapshot.secrets[key]
	path := c.snapshot.filePaths[key]
	c.mu.RUnlock()

	if !ok || entry.Type != SecretTypeFile || path == "" {
		return "", false
	}
	return path, true
}

// materialise writes every file-type secret of a sync that is about to be published
// and returns the paths to publish with it, plus the previous files it replaces.
// It runs before the snapshot is published, so a subscriber - or any reader - that
// sees the new snapshot also sees its files.
//
// Each value goes to a fresh os.CreateTemp file in the client's private 0700
// directory: a random name (no key or value digest on disk), created exclusively
// at 0600, and published only after it has been written and closed, so no reader
// can open a partial file. A value already on disk unchanged is kept. A write that
// fails leaves nothing behind and keeps the previous file published.
//
// It refuses with ErrClosed once Close has begun: Close takes fileMu to remove the
// directory, so a sync that slipped past its own closed check cannot re-create it.
func (c *Client) materialise(secrets map[string]secretEntry, previous map[string]string) (map[string]string, []string, error) {
	c.fileMu.Lock()
	defer c.fileMu.Unlock()
	if c.closed.Load() {
		return nil, nil, ErrClosed
	}

	// The directory is checked before anything in it is trusted: an unchanged
	// value is kept only if it is still inside a private directory of ours. A
	// directory that turned into something else is abandoned untouched - no file
	// in it is kept, rewritten or removed.
	var abandoned string
	if c.fileDir != "" && hasFileSecret(secrets) && !privateDir(c.fileDir) {
		c.log.Warn("the file-secret directory is gone or changed - creating a new one")
		abandoned, c.fileDir, c.fileDigests = c.fileDir, "", nil
	}

	paths := make(map[string]string)
	var dir string
	for key, entry := range secrets {
		if entry.Type != SecretTypeFile {
			continue
		}
		if path := c.materialiseOne(key, entry.Value, previous[key], &dir); path != "" {
			paths[key] = path
		}
	}
	return paths, c.supersededFiles(paths, previous, abandoned), nil
}

// materialiseOne returns the path to publish for one file-type secret: the
// previous file when the value is unchanged and still on disk, a freshly written
// one otherwise, or the previous file (possibly "") when writing fails. dir is the
// directory, created on first need and shared across one materialise call.
func (c *Client) materialiseOne(key, value, prev string, dir *string) string {
	digest := sha256.Sum256([]byte(value))
	if prev != "" && c.fileDigests[key] == digest && c.fileStillThere(prev) {
		return prev
	}
	if *dir == "" {
		d, err := c.ensureFileDirLocked()
		if err != nil {
			c.log.Error("creating the file-secret directory failed", "error", err)
			return prev
		}
		*dir = d
	}
	path, err := c.writeSecretFile(*dir, []byte(value))
	if err != nil {
		c.log.Error("writing a file-type secret failed - the previous file stays in place", "key", key, "error", err)
		return prev
	}
	if c.fileDigests == nil {
		c.fileDigests = make(map[string][sha256.Size]byte)
	}
	c.fileDigests[key] = digest
	return path
}

// supersededFiles lists the previous files the new paths no longer name - except
// those in an abandoned directory, which is left untouched - and forgets the
// digests of secrets that are gone.
func (c *Client) supersededFiles(paths, previous map[string]string, abandoned string) []string {
	var superseded []string
	for key, prev := range previous {
		if paths[key] != prev && (abandoned == "" || filepath.Dir(prev) != abandoned) {
			superseded = append(superseded, prev)
		}
		if _, still := paths[key]; !still {
			delete(c.fileDigests, key)
		}
	}
	return superseded
}

// fileStillThere reports whether a published file is still a regular file inside
// the client's current directory - a temp cleaner may have removed either.
func (c *Client) fileStillThere(path string) bool {
	if c.fileDir == "" || filepath.Dir(path) != c.fileDir {
		return false
	}
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

// removeSuperseded unlinks files a newly published snapshot no longer names. It
// runs after publication, so a reader holding an old path keeps it until then.
func (c *Client) removeSuperseded(paths []string) {
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			c.log.Error("removing a superseded file-type secret failed", "error", err)
		}
	}
}

// ensureFileDirLocked returns this client's private secret directory, creating it
// on first use - lazily, so a client that never materialises a file-type secret
// leaves nothing on disk - and again whenever the one it had is gone or is no
// longer a private directory (a temp cleaner removed it, or something replaced it
// with a symlink). Called with fileMu held.
//
// os.MkdirTemp applies 0700 itself, so there is no window in which the directory
// is traversable, and its random suffix keeps clients apart in this process and
// in any other on the host.
func (c *Client) ensureFileDirLocked() (string, error) {
	if c.fileDir != "" {
		if privateDir(c.fileDir) {
			return c.fileDir, nil
		}
		c.log.Warn("the file-secret directory is gone or changed - creating a new one")
		// Nothing in the old location is trusted or touched; every file is rewritten.
		c.fileDir = ""
		c.fileDigests = nil
	}
	dir, err := os.MkdirTemp("", "nexus-secrets-")
	if err != nil {
		return "", err
	}
	c.fileDir = dir
	return dir, nil
}

// privateDir reports whether dir is still a real directory (not a symlink) with
// mode 0700, as os.MkdirTemp created it.
func privateDir(dir string) bool {
	fi, err := os.Lstat(dir)
	return err == nil && fi.IsDir() && (runtime.GOOS == "windows" || fi.Mode().Perm() == 0o700)
}

func hasFileSecret(secrets map[string]secretEntry) bool {
	for _, e := range secrets {
		if e.Type == SecretTypeFile {
			return true
		}
	}
	return false
}

// writeSecretFile writes value to a new exclusive 0600 file in dir and returns its
// path. On any failure the file is removed: a partial file is never left behind.
//
// os.CreateTemp creates with O_EXCL, so nothing already in the directory - a file
// or a symlink - is reused or followed. On Windows the 0600 mode has no effect; the
// file inherits the per-user temp directory's ACL.
func (c *Client) writeSecretFile(dir string, value []byte) (string, error) {
	f, err := os.CreateTemp(dir, "nexus-*")
	if err != nil {
		return "", err
	}
	write := c.writeSecretHook
	if write == nil {
		write = func(f *os.File, b []byte) error {
			_, err := f.Write(b)
			return err
		}
	}
	if err := write(f, value); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
