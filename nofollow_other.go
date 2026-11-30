//go:build !unix

package nexus

// oNoFollow is zero on platforms without O_NOFOLLOW. Windows has no equivalent
// open flag; a materialised file-type secret there inherits the temp directory's
// ACL, which is user-scoped for the standard per-user temp location. O_EXCL still
// applies, so an existing object at the path is never written through.
const oNoFollow = 0
