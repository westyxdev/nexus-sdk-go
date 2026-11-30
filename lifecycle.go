package nexus

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// ErrClosed is returned by a call made after Close.
var ErrClosed = errors.New("nexus: client is closed")

// goBackground starts fn on a goroutine the client owns, or reports false once
// Close has begun. Registration and Close's state change share lifeMu, so a
// registration always happens before Close waits (sync.WaitGroup.Go requires that
// when the group may be empty). fn runs on the client-lifetime context behind
// recoverWorker: an SDK goroutine must never take the host process down.
func (c *Client) goBackground(name string, fn func(ctx context.Context)) bool {
	c.lifeMu.Lock()
	defer c.lifeMu.Unlock()
	if c.closed.Load() {
		return false
	}
	c.liveWorkers.Add(1)
	ctx := c.backgroundContext()
	c.bgWG.Go(func() {
		defer c.liveWorkers.Add(-1)
		defer c.recoverWorker(name)
		fn(ctx)
	})
	return true
}

// Close stops every background goroutine, removes the private directory holding
// materialised file-type secrets and releases the connections the SDK opened.
//
// Close is the only cleanup point for materialised file-type secrets: Go runs
// nothing on os.Exit, finalizers are not guaranteed to run before termination,
// and the SDK deliberately installs no signal handler. Files left behind by a
// process that exits without Close are 0600 inside a 0700 directory.
//
// Close is safe to call any number of times from any number of goroutines. Every
// call returns only after the shutdown has finished, and every call returns the
// same error: the directory removal's cause, or nil. Calls made on the client
// afterwards return ErrClosed or serve the last cached values.
func (c *Client) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.shutdown() })
	return c.closeErr
}

func (c *Client) shutdown() error {
	c.lifeMu.Lock()
	c.closed.Store(true)
	c.lifeMu.Unlock()

	if c.streamCancel != nil {
		c.streamCancel()
	}
	if c.bgCancel != nil {
		c.bgCancel()
	}
	// No worker can register any more, so this waits for every one of them -
	// including a sync midway through materialising a file that would otherwise
	// re-create what the cleanup below removes.
	c.bgWG.Wait()

	c.fileMu.Lock()
	dir := c.fileDir
	c.fileDir = ""
	c.fileDigests = nil
	c.fileMu.Unlock()
	c.mu.Lock()
	c.snapshot.filePaths = nil
	c.mu.Unlock()

	var err error
	if dir != "" {
		removeAll := c.removeAll
		if removeAll == nil {
			removeAll = os.RemoveAll
		}
		if rmErr := removeAll(dir); rmErr != nil {
			// The cause only: a *fs.PathError would carry the directory's name, and
			// errors.Is still reaches fs.ErrPermission and its kin through it.
			cause := rmErr
			if inner := errors.Unwrap(rmErr); inner != nil {
				cause = inner
			}
			err = fmt.Errorf("nexus: removing the file-secret directory: %w", cause)
			c.log.Error("removing the file-secret directory failed", "error", cause)
		}
	}

	c.subMu.Lock()
	c.subscribers = nil
	c.subMu.Unlock()

	if c.ownsClients {
		c.httpClient.CloseIdleConnections()
		c.streamClient.CloseIdleConnections()
	}
	if c.wif != nil && c.wif.meta != nil {
		c.wif.meta.CloseIdleConnections()
	}
	return err
}
