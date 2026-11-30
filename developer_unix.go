//go:build unix

package nexus

import (
	"fmt"
	"io/fs"
)

// checkCredentialFileMode refuses a credentials file that any other local user
// can read. The Westyx CLI writes it 0600 inside a 0700 directory, so a wider
// mode means something else rewrote it - and the file holds a live bearer token.
func checkCredentialFileMode(path string, mode fs.FileMode) error {
	if perm := mode.Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%s is mode %#o and holds a live session token; it must not be readable by other local users - run 'chmod 600 %s', or 'westyx dev setup' to rewrite it", path, perm, path)
	}
	return nil
}
