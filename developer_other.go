//go:build !unix

package nexus

import "io/fs"

// checkCredentialFileMode is a no-op off unix: Windows expresses file access
// through ACLs, which fs.FileMode does not represent, so a permission bit test
// there would reject correct files and accept wrong ones.
func checkCredentialFileMode(_ string, _ fs.FileMode) error { return nil }
