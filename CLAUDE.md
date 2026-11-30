# Nexus Go SDK

This is one of the Westyx Nexus SDKs - eight backend SDKs (Go, .NET, Node.js, Python, Spring Boot, Kotlin, PHP, Rust) and three browser SDKs (Angular, React, Vue) sharing one wire contract against the Nexus API. Two invariants apply everywhere: `is_public` was removed from the sync contract (2026-05-25) - a public (`wxp_`) key receives all configs and flags with no per-item visibility filter, and a secret operation is refused by key type/service kind instead; and every release is **tag-driven** - a pushed `vX.Y.Z` git tag on a commit reachable from `origin/main` triggers the publish pipeline, a `main` commit alone releases nothing. This file covers only this repository's own identity, build, test and release commands.

## Identity
- Three modules, one repository:
  - `github.com/westyxdev/nexus-sdk-go` - the core client. **No dependencies.**
  - `github.com/westyxdev/nexus-sdk-go/openfeature` - the OpenFeature provider.
  - `github.com/westyxdev/nexus-sdk-go/wifaws` - the `aws_iam` WIF provider. This is
    the only module that brings `aws-sdk-go-v2`, and it exists precisely so the
    core module does not: Go has no optional dependencies, so anything in the core
    is in every consumer's build.
- Minimum: Go 1.26.0 (`go.mod` `go 1.26.0`). Keep it at the **oldest supported Go
  major**, never at a patch version - the `go` directive is a hard floor for every
  consumer, transitively, and Go supports only the two newest majors. Raise it when a
  new major ships and the oldest one leaves support.

## How the sub-modules see the core

`openfeature/go.mod` and `wifaws/go.mod` each carry a filesystem replace:

```
replace github.com/westyxdev/nexus-sdk-go => ../
```

so they build against the working tree rather than a released core. Without it their
tests would validate whatever version their `require` names - and no `require` can
name the version a release is in the middle of creating.

**A replace applies only in the main module and is ignored in dependencies**, so a
consumer importing `wifaws` resolves the core from the proxy at the required version,
exactly as if the replace were not there. That is what makes it safe to ship.

Do not add a `go.work`: it would be a second mechanism doing the same job, and the
two can disagree.

## Build / test

Each module has its own `go.mod`, so `./...` does not cross the boundary - run the
commands in each of `.`, `openfeature/` and `wifaws/`.

- Build (compile-only): `go build ./...`
- Vet: `go vet ./...`
- Test: `go test -race -count=1 ./...`
- Lint: `golangci-lint run ./...` in each module. The config enables `gosec`,
  `errorlint`, `bodyclose`, `noctx`, `contextcheck`, `nilerr` and others on top of
  the default set; fix findings rather than widening the exclusions.
- Vulnerabilities: `govulncheck ./...` in each module. This reports standard-library
  vulnerabilities for the toolchain in use, so a finding here is often "the
  toolchain is behind" rather than a dependency problem.

## Release

Tag-driven. There is no publish job: Go consumers fetch each module directly from
its git tag via the module proxy (proxy.golang.org), so **pushing the semver tag IS
the release**. Tags must sit on a commit reachable from `origin/main`. No tag = no
release.

All three modules are released together, and the sub-module `require` lines already
name the version being released - the filesystem replace is what lets that be true
before the tag exists.

1. In the release commit (on the PR, not afterwards): bump `openfeature/go.mod` and
   `wifaws/go.mod` to require the core at `vX.Y.Z`, and set `Version` in `version.go`
   and the top `CHANGELOG.md` entry to `X.Y.Z` (CI checks both).
2. Merge and **wait for the `main` pipeline to go green**.
3. Tag and push `vX.Y.Z`; wait for its tag pipeline and for the version to appear on
   proxy.golang.org; then tag and push `openfeature/vX.Y.Z` and `wifaws/vX.Y.Z`.

Verify with `go list -m github.com/westyxdev/nexus-sdk-go@vX.Y.Z` (and the same for each
sub-module) rather than trusting the tag - the proxy has to have picked it up before a
consumer can resolve it. Check the sub-modules from a scratch directory, so the
replace is not in effect and the real proxy resolution is exercised.

## Docs to update on release
- This repo's own README
- This SDK's wiki - a separate git repository (`go.wiki`)
- This SDK's page in the `public-documentation` repository's `sdks/go` directory, sibling to this repo
