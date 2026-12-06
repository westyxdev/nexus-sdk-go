module github.com/westyxdev/nexus-sdk-go/openfeature

go 1.26.0

toolchain go1.26.11

require (
	github.com/open-feature/go-sdk v1.20.0
	github.com/westyxdev/nexus-sdk-go v0.22.1
)

require go.uber.org/mock v0.6.0 // indirect

// The core module is this repository's root. A filesystem replace is what makes this
// module buildable and testable from a clean checkout - without it the core would be
// fetched from the proxy at the version required above, which does not exist yet while
// the release that creates it is being prepared, and whose own `go` directive would
// then constrain this module's minimum Go version.
//
// Consumers are unaffected: a replace directive applies only in the main module and is
// ignored in dependencies, so anyone importing this module resolves the required
// version from the proxy as normal.
replace github.com/westyxdev/nexus-sdk-go => ../
