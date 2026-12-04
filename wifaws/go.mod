module github.com/westyxdev/nexus-sdk-go/wifaws

go 1.26.0

toolchain go1.26.11

require (
	github.com/aws/aws-sdk-go-v2 v1.48.1
	github.com/aws/aws-sdk-go-v2/config v1.33.22
	github.com/aws/aws-sdk-go-v2/credentials v1.21.4
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.10
	github.com/westyxdev/nexus-sdk-go v0.22.0
)

require (
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.13 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.13 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.13 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.26 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.13 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.14.1 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.39.6 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.44.6 // indirect
	github.com/aws/aws-sdk-go-v2/service/sts v1.53.1 // indirect
	github.com/aws/smithy-go v1.28.10 // indirect
)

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
