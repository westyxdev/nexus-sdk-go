# nexus-sdk-go

Official Go SDK for [Westyx Nexus](https://westyx.dev) - the centralised secrets, feature flags
and config service. It keeps a service's values in memory, so every read answers without a network
call, and a live connection delivers a change made in the console within milliseconds.

**Documentation: [docs.westyx.dev/sdks/go](https://docs.westyx.dev/sdks/go)** - start with
[Installation](https://docs.westyx.dev/sdks/go/installation). The
[wiki](https://github.com/westyxdev/nexus-sdk-go/wiki) carries the same pages.

## Modules

| Module | What it gives you |
|---|---|
| `github.com/westyxdev/nexus-sdk-go` | The client: sync, in-memory cache, live updates, workload identity. Standard library only. |
| `github.com/westyxdev/nexus-sdk-go/openfeature` | The OpenFeature provider |
| `github.com/westyxdev/nexus-sdk-go/wifaws` | AWS IAM workload identity (ECS, Fargate, Lambda, EC2); brings the AWS SDK |

The three are tagged together and share one version number. Go 1.26 or newer.
Latest release: **v0.21.0** - see the
[version history](https://docs.westyx.dev/sdks/go/version-history).

## Install

```sh
go get github.com/westyxdev/nexus-sdk-go@v0.21.0
```

`go get` resolves the module through the public `proxy.golang.org` - no credentials are required.

## Quick start

```go
client, err := nexus.NewClient(ctx, nexus.Config{
    BaseURL: os.Getenv("NEXUS_URL"),     // https://<slug>.westyx.dev
    APIKey:  os.Getenv("NEXUS_API_KEY"), // wxs_... for a backend service
    Logger:  slog.Default(),
})
if err != nil {
    log.Fatalf("nexus: %v", err)
}
defer client.Close()

dbURL, _ := client.GetConfig("database.url")
stripeKey, err := client.GetSecret("stripe.key")
newCheckout := client.GetFlag("new.checkout", false)
```

`NewClient` performs the first sync and starts the live stream; `Close` stops it and removes the
client's file-type secrets. Every read is served from memory.

## Building from source

```sh
go vet ./... && go test -race ./...
(cd openfeature && go test -race ./...)
(cd wifaws && go test -race ./...)
```

## Publishing

There is no separate package registry for Go modules: a semver tag is the release, and
`proxy.golang.org` caches the module on first use. The core and the two sub-modules are tagged on
the same commit (`vX.Y.Z` first, then `openfeature/vX.Y.Z` and `wifaws/vX.Y.Z` once the core
version is on the proxy), and the sub-modules' `go.mod` must require that exact core version - the
tag pipeline checks it, as well as `Version` in `version.go` against the tag. A published version can never
change on the proxy, so wait for the tag pipeline before announcing a release.

## License

MIT
