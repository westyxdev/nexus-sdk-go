//go:build !unix

package nexus

import "os"

const oNonBlock = 0

func openCredentialFile(path string, extra int) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|extra, 0) //nolint:gosec // G304: a platform projection path or the CLI's own file
}
