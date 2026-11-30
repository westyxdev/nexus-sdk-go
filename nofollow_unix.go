//go:build unix

package nexus

import "syscall"

// oNoFollow makes an open fail rather than follow a symlink at the target path.
// Materialised file-type secrets live in a directory private to the client, but
// the refusal keeps the no-redirect guarantee local to the open itself rather
// than dependent on the directory's permissions.
const oNoFollow = syscall.O_NOFOLLOW
