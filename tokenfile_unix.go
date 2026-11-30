//go:build unix

package nexus

import (
	"os"
	"syscall"
)

// oNonBlock makes opening a FIFO return at once instead of waiting for a writer, so
// a pipe planted at a credential path is refused by the regular-file check rather
// than blocking construction forever.
const oNonBlock = syscall.O_NONBLOCK

func openCredentialFile(path string, extra int) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|oNonBlock|extra, 0) //nolint:gosec // G304: a platform projection path or the CLI's own file
}
