# Changelog

## [0.23.0] - 2026-12-23

### Added

- **Closed-network HTTP/1.1 `CONNECT` proxy and custom Root CA support:** added `ClosedNetwork *bool`
  (`WESTYX_CLOSED_NETWORK`), `ProxyPort *int` (`WESTYX_PROXY_PORT`, default `24790`), `ProxyURL string`
  (`WESTYX_PROXY_URL`), and `CACertFile string` (`WESTYX_CA_CERT`) to `nexus.Config` with ADR 0010
  per-field precedence. Proxy and custom Root CA apply exclusively to Nexus sync, SSE stream, and
  `/v1/auth/token-exchange` transports; cloud metadata/IMDS keeps `Proxy: nil` and Entra ID token
  exchange keeps `http.ProxyFromEnvironment` with no Nexus CA.

### Changed

- **Fail-closed custom `HTTPClient` guard:** `NewClient` fails fast if `Config.HTTPClient` is set
  while a Nexus proxy URL or `CACertFile` resolves active. Note that `westyx dev run` injects
  `WESTYX_CLOSED_NETWORK=true`, which fails fast on applications that inject a custom `HTTPClient`.

## [0.22.1] - 2026-12-06

### Fixed

- **WIF `auto` detection order:** check `$AWS_WEB_IDENTITY_TOKEN_FILE` and
  `$AZURE_FEDERATED_TOKEN_FILE` before `/var/run/secrets/kubernetes.io/serviceaccount/token`, so
  EKS IRSA and AKS Workload Identity pods using `Provider: "auto"` select `aws` or `azure`
  (including Entra ID `client_assertion` exchange when `Audience` is `api://<client-id>`)
  instead of the mounted Kubernetes ServiceAccount token.
- `openfeature` and `wifaws` require the core at `v0.22.1`.

### Changed

- **Upgrade note (`Provider: "auto"` on EKS IRSA / AKS pods):** pods that mount both the default
  Kubernetes ServiceAccount token and `$AWS_WEB_IDENTITY_TOKEN_FILE` or
  `$AZURE_FEDERATED_TOKEN_FILE` now send the cloud-projected token (or Entra ID access token when
  `Audience` is `api://...`) instead of the ServiceAccount token. Deployments relying on a
  `kubernetes` trust policy matched to the ServiceAccount token should either update the trust
  policy or set `Provider: "kubernetes"` explicitly; AKS pods with `Audience: "api://..."` and an
  incomplete Entra ID environment (`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_AUTHORITY_HOST`)
  now fail with `ErrWIFNotConfigured` instead of falling back to `kubernetes`.

## [0.22.0] - 2026-12-04

### Added

- **AKS Workload Identity Entra ID `client_assertion` exchange:** when `$AZURE_FEDERATED_TOKEN_FILE`,
  `$AZURE_CLIENT_ID`, `$AZURE_TENANT_ID`, and `$AZURE_AUTHORITY_HOST` are set and `WIFConfig.Audience`
  is configured to an Entra ID Application ID URI (`api://<client-id>`), the `azure` WIF provider
  exchanges the projected federated JWT at `${AZURE_AUTHORITY_HOST}${AZURE_TENANT_ID}/oauth2/v2.0/token`
  (`grant_type=client_credentials`, `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`,
  `scope=<audience>/.default`) to obtain a genuine Entra ID v2.0 access token matching a Nexus `azure`
  trust policy (`iss: ${AZURE_AUTHORITY_HOST}<tenant>/v2.0`, e.g. `https://login.microsoftonline.com/<tenant>/v2.0`
  in public cloud, `aud: api://<client-id>`).
  Without an `api://...` audience, the direct `$AZURE_FEDERATED_TOKEN_FILE` path (for a Nexus
  `kubernetes` trust policy) stays unchanged.

### Changed

- **AKS Workload Identity with `Audience: "api://<client-id>"`:** deployments that previously set
  an `api://...` `WIFConfig.Audience` alongside `$AZURE_FEDERATED_TOKEN_FILE` now perform the Entra
  ID token exchange instead of posting the projected AKS JWT directly. If your Nexus trust policy is
  still configured for the AKS OIDC issuer (`kubernetes`), either clear `WIFConfig.Audience` to keep
  the direct path or switch the trust policy to `azure` (`${AZURE_AUTHORITY_HOST}<tenant>/v2.0`).
- `openfeature` and `wifaws` require the core at `v0.22.0`.

### Security

- Validates `AZURE_AUTHORITY_HOST` (HTTPS required, rejects userinfo, query strings, fragments, and
  extra paths), `AZURE_TENANT_ID`, and `AZURE_CLIENT_ID`; refuses HTTP redirects, bounds response
  bodies to 64 KiB, enforces a 10 s timeout, and never includes `client_assertion`, `access_token`,
  or Entra error response bodies in SDK errors.

## [0.21.0] - 2026-11-30

### Breaking

- Module path moved to `github.com/westyxdev/nexus-sdk-go` (`github.com/westyxdev/nexus-sdk-go/openfeature`, `github.com/westyxdev/nexus-sdk-go/wifaws`). Update your `go.mod` and import paths when upgrading.

## [0.20.0] - 2026-11-26

### Breaking

- Go 1.26 or newer: all three modules declare `go 1.26.0`; Go 1.25 left support when Go 1.27 shipped.
- `RunStream` is no longer exported: `NewClient` already runs the stream and `Close` stops it. Delete
  any `go client.RunStream(ctx)` call.
- `KeyType()` reports the key type the backend sends: `"sk"`, `"pk"` (also a WIF session on a
  frontend service) or `"wif"`.
- During a quarantine or an emergency lockdown, `Sync`, `EvaluateAB` and the secret writes are refused
  without a request and return `*QuarantinedError` / the `ErrServiceLocked` error.
- A 423 `service_locked` is a five-minute hold that ends with one background probe, instead of
  stopping the stream until an explicit `Sync`.
- A refusal from the WIF token exchange (401, 403, 404, 410, 423, quarantine) is returned as it is;
  the held session or the `APIKey` is used only when the exchange is unreachable or answers 5xx.
- `Close` returns the cause when the file-secret directory cannot be removed.
- An `OIDCToken` loses surrounding whitespace and is refused if it still holds whitespace, a control
  character or a non-ASCII byte.
- The Azure IMDS path requires `WIFConfig.Audience` of the form `api://<client-id>`.
- `wifaws` refuses regions outside the commercial and GovCloud partitions (`cn-*`, ISO, European
  Sovereign Cloud), whose STS hosts Nexus does not replay.
- Developer credentials match the client's origin (scheme, host, port).
- `Config.BaseURL` with credentials, a query string or a fragment, any scheme other than `https`
  (or `http` on loopback), and an `APIKey` with whitespace or control characters are refused.
- OpenFeature: `FloatEvaluation` returns `TYPE_MISMATCH` for an integer beyond 2^53.
- OpenFeature: requires `github.com/open-feature/go-sdk` v1.20.0.

### Added

- `X-Nexus-SDK: go/<version>` on every request to Nexus; `nexus.Version`.
- `Client.HaltReason()` with `HaltReason` values; `ErrTenantDeleted` (410); `ErrClosed`;
  `FallbackReasonHalted` and `FallbackReasonBilling`.
- OpenFeature: the provider implements `StateHandler` / `ContextAwareStateHandler`, so the OpenFeature
  API's `Shutdown` and a replacing `SetProvider` release it.

### Fixed

- One response classifier and one hold state for sync, stream, evaluate-ab, writes and the token
  exchange; background work sends nothing during any hold; quarantine bounded to [5 s, 24 h]
  (westyx/nexus/roadmap#146, #293).
- The stream: holds before every connect, backoff with jitter that resets only after 30 s of uptime,
  a connect/header deadline on any transport, bounded SSE lines, and event syncs coalesced off the
  reader (#147, #292).
- `auth_expiring` renews the session and reopens the stream; a session lifetime under a minute no
  longer renews on every request; `expires_in` is bounded; a 401 on the session renews once
  (#144, #294, #307).
- Cloud metadata requests (GCP, Azure IMDS, AWS IMDS and container credentials) never use a proxy or
  follow a redirect; token files are read through a bounded, non-blocking open (#144, #297).
- `Close` waits for every goroutine and every caller; file-type secrets are written before the sync
  that delivers them is published, under random names, and a directory removed by a temp cleaner is
  re-created (#145, #295).
- `/v1/sync` contract tests from the backend's own types; secret operations refused on a frontend
  service; `GetSecretFilePath` refreshes past the TTL (#143).
- Cookie jars inherited from a consumer `http.Client` are not used; `OIDCToken`, `AWSSignedRequest`
  and `Config` never print or marshal a credential (#148).
- A panicking log handler can no longer end the process from an SDK goroutine (#308).
- OpenFeature: the targeting memo is keyed by targeting key and attributes, evicts in O(1), never
  stores an answer from before a snapshot change, and survives a cancelled or panicking request
  (#142, #298).

### Changed

- CI: Go 1.26.11 / 1.27.4 images, golangci-lint v2.15.0, govulncheck v1.10.0 on both legs, sub-module
  tags run the full pipeline (#149).
- `wifaws`: aws-sdk-go-v2 v1.48.1, config v1.33.22.
- `openfeature` and `wifaws` require the core at `v0.20.0`.

## [0.19.0] - 2026-11-19

- **HTTP 423 `service_locked`:** adds `ErrServiceLocked` and `FallbackReasonServiceLocked`; `RunStream` exits immediately on `423` and background sync retries halt until an explicit `Sync` succeeds.
- **OpenFeature provider:** suppresses repeated `EvaluateAB` requests while the service is locked down, serving the cached snapshot as `STALE`.
- **`EvaluateAB` error propagation:** propagates `ErrEnvironmentDisabled` and `ErrServiceLocked` to client-level state.

## [v0.18.2] - 2026-11-12

### Fixed

- The OpenFeature provider stops calling `EvaluateAB` while the environment is switched off: an error
  matching `nexus.ErrEnvironmentDisabled` serves the snapshot as `STALE`, logs one warning, and holds
  every further targeted request - for any identity - for the add-on suppression window; a successful
  evaluation clears it. It sent a request for every new identity.

## [v0.18.1] - 2026-11-11

### Fixed

- `ErrSessionExpired` is returned when the WIF session has expired, its refresh failed and there
  is no `APIKey`; it wraps the refresh error. Before, the bare refresh error came back and
  `ErrSessionExpired` was not reachable.
- A refresh that fails while the session is still valid uses the session until it expires,
  with a `Warn` record, instead of failing the request.
- With an `APIKey`, an expired session falls back to the key instead of being sent.
- A credential that is gone (`ErrWIFNotConfigured`) fails closed at once when there is no
  `APIKey`.

### Changed

- `openfeature` and `wifaws` require the core at `v0.18.1`.

## [v0.18.0] - 2026-11-11

### Breaking

- `ExchangePayloadFunc` returns an `ExchangeCredential` - `nexus.OIDCToken` or
  `nexus.AWSSignedRequest` - instead of the JSON request body; the SDK writes the body.
  **Migration:** `wifaws.ExchangePayload` needs no change (upgrade `wifaws` with the core); a
  producer of your own returns `nexus.OIDCToken{Token: token}` instead of the marshalled body.

### Added

- `*APIError` (`Op`, `StatusCode`, `Code`) for any status with no sentinel, and
  `ErrEnvironmentDisabled`, matched with `errors.Is`, for 403 `environment_disabled` - on sync,
  `EvaluateAB`, the writes and (wrapped with `ErrWIFTokenExchangeFailed`) the token exchange.
  While it holds, the background refresh waits five minutes between attempts and the stream
  reconnects on the cooldown schedule (`FallbackReasonEnvironmentDisabled`) without counting a
  transport failure; the first successful sync clears it.
- `Client.SyncErrors()` and `SyncError`: the resources the server left out of the last sync.
  Each is logged once as a `Warn` record when it first appears; `Config.DisableSyncErrorLog`
  turns that off.
- A `client loaded` startup record naming the configs, secrets and flags the first sync
  delivered, never a value. With no `Logger`, `WESTYX_NEXUS_LOG_STARTUP=1` (`LogStartupEnv`)
  writes it to standard error.

### Fixed

- Concurrent syncs - a caller's, the background refresh and a stream-triggered one - apply
  their responses one at a time, so an older response can no longer replace a newer one. A
  caller waiting for its turn returns `ctx.Err()` when its context ends.
- A successful stream connection resets the consecutive-failure count and the backoff, so
  failures before it no longer add up to a fallback, and a later failure retries after 1 s.
- `go.mod` pins the toolchain to go1.26.11 (GO-2026-6859 in `net/http`).

### Changed

- CI builds and tests each module with Go 1.25, 1.26 and 1.27 themselves (`GOTOOLCHAIN=local`).
- The README is a landing page; the documentation lives on docs.westyx.dev and the wiki.

## [v0.17.0] - 2026-09-30

### Added

- `NewClient` reads the endpoint from `WESTYX_SERVICE_ENDPOINT` when `Config.BaseURL`
  is empty; exported as `nexus.ServiceEndpointEnv`.

### Fixed

- An endpoint without a host is reported as `no host` instead of a malformed error.

## [v0.16.1] - 2026-08-30

### Security

- **The Go toolchain is pinned to 1.25.13** (`go.mod`, and the `openfeature` and
  `wifaws` submodules), closing four disclosed standard-library CVEs fixed in that
  patch (GO-2026-5026, GO-2026-6218, GO-2026-6090, GO-2026-5972), including one in
  `net/http`. `GOTOOLCHAIN=auto` is required in any build environment that pins an
  older Go image, or the `toolchain` line is silently ignored and the stale,
  vulnerable standard library is used regardless of this pin.

### Fixed

- **A 402 Payment Required no longer suspends background refresh indefinitely.**
  The client now retries on its own every five minutes, the same throttle every
  other Nexus SDK already applies, instead of requiring an explicit `Sync` call
  to notice the tenant's invoices were settled. `BillingOverdue()` still reports
  the last known state and still clears on the first successful sync - the only
  change is that the client now makes that attempt itself.

## [v0.15.0] - 2026-08-13

### Security

- **Printing a `Config` or a `*Client` cannot print the credential it carries.** Both
  implement `fmt.Stringer`, `fmt.GoStringer` and `slog.LogValuer`, so `%v`, `%+v`,
  `%#v`, `%s`, the `Print` family and every `slog` handler render a redacted form that
  still names the base URL, the key type, the WIF provider and the cache's sizes.
  Before this release those channels rendered the struct by reflection, which reached
  the API key on a `Config` and the API key plus every cached secret value on a
  `*Client`; if a client or config was ever passed to a logger or a `%v`, treat the
  values in that output as exposed. One case remains outside the SDK's reach and is
  documented in the README: `fmt` cannot call a method on a value it reaches through an
  *unexported* field, so a consumer struct holding a `Config` in one is rendered field
  by field.
- **A redirect is refused rather than followed.** `net/http` strips its own sensitive
  headers when a redirect changes domain but copies every other header, including a
  custom one - so following a redirect would have sent `X-Nexus-API-Key` to the host
  the response named, and let that host's payload become the cache. A Nexus endpoint
  does not redirect; the error names the location. A consumer-supplied `*http.Client`
  is unaffected: the policy is set on the SDK's own copy.
- **A secret operation is refused when the backend classifies the key as public**, not
  only when it carries the `wxp_` prefix. `key_type` arrives with every sync and is now
  read: a key is public if either signal says so, because the guard's answer is a
  refusal. `KeyType()` reports the same effective type.

### Fixed

- **A `Retry-After` above roughly 9.2e9 seconds no longer overflows** into a negative
  duration. Found by fuzzing; the clamp at the call site had been absorbing it.
- **A failed `NewClient` releases the connections it opened.** An SDK-built transport
  kept a socket and two goroutines per failed attempt until its idle timeout, which
  accumulated when a caller retried a failing initial sync.
- **A developer credential expiring inside the 60-second refresh window is refused**,
  with the renew command, on both the credentials file and `WESTYX_DEV_TOKEN`.
  Accepting one made every subsequent request re-read the file and install the same
  entry again.
- **A `dev-credentials.json` entry matches a client whose endpoint spells the default
  port explicitly.** `https://svc.westyx.dev:443` and `https://svc.westyx.dev` are the
  same service - no client sends a default port in the `Host` header - while `:8443`
  and `:9443` remain different ones.

### Added

- **`Client.SnapshotRevision() uint64`** - how many times a sync has replaced the
  cache's contents. A 304, a stream reconnect and a failed attempt leave it unchanged,
  so it answers "did the configuration change" for anything holding a derived value.
- **`Client.Subscribe(fn func()) (cancel func())`** - `fn` runs after a sync has made
  the new snapshot visible, so a read inside it sees the new values. A panic is
  contained; the callback runs on the SDK's goroutine and must return promptly.
- **The OpenFeature provider emits `PROVIDER_CONFIGURATION_CHANGED`** through the Go
  SDK's `EventHandler` contract, naming the changed flag keys, and drops its
  targeted-evaluation memo on every configuration change - a rollout percentage or a
  cohort rule can move without any snapshot value moving with it.
- **`openfeature.NewProvider(client, opts...) (*NexusProvider, error)`** reports an
  invalid option instead of panicking. `New` keeps its signature and is now its
  `Must`-style wrapper.
- **`NexusProvider.Close()`** releases the client subscription. Optional: closing the
  client releases it too.

## [v0.14.0] - 2026-08-09

### Breaking

- **`WIFConfig.Provider` and the `WIFProvider*` constants are typed `nexus.WIFProvider`.**
  `WIFConfig{Provider: "kubernetes"}` still compiles - an untyped string constant
  converts. What breaks is assigning a constant to a `string` variable
  (`var s string = nexus.WIFProviderKubernetes`) and passing `cfg.Provider` to a
  `func(string)`; add a `string(...)` conversion at those two call shapes. The
  token-exchange response field is typed too, but is deliberately not validated on
  decode, so a provider the backend adds later still decodes.
- **`ExchangePayloadFunc` takes a second parameter, `nexus.ExchangeTarget`,**
  carrying the client's `ServerID` (the `BaseURL` host) and `BaseURL`. A custom
  implementation gains `, _ nexus.ExchangeTarget` in its signature. `TokenSourceFunc`
  is unchanged.
- **`wifaws.Config.ServerID` is optional.** A Nexus client passes its own `BaseURL`
  host, so the field can be dropped from an existing `wifaws.ExchangePayload` call. A
  value that disagrees with the client's host is now an error rather than being signed
  as given.
- **`Provider: WIFProviderAWSIAM` together with `WIFConfig.TokenSource` is rejected at
  construction.** The two halves disagree about the kind of credential: `aws_iam`
  authenticates with a signed STS request, a token source yields a bearer token. The
  pair previously resolved to the bearer path. Build the credential with
  `wifaws.ExchangePayload` and pass it as `ExchangePayload`, or drop `Provider`.

### Added

- **The `developer` WIF provider.** On a machine set up with
  `westyx dev setup --service=<name>`, `WIFConfig{Enabled: true}` authenticates from
  the session the Westyx CLI already obtained. It is discovered ambiently, from
  `$WESTYX_DEV_TOKEN` first and then the CLI's `dev-credentials.json`, matched to the
  client's endpoint. **No token exchange happens** - the CLI performed it - so the
  session is used directly as the bearer credential, and `developer` never appears on
  the wire. It is probed last in auto-detection, after every cloud provider, and the
  credentials file is re-read on every refresh so a renewed credential is picked up
  without a restart. An expired credential fails with the command that renews it.
- **`WIFProvider.Valid()` and `WIFProvider.String()`.**

### Fixed

- **An override that names its provider is logged as that provider.**
  `Provider: WIFProviderAWSIAM` alongside `ExchangePayload` reported `wif=custom`; the
  credential was always the right one, only the label was wrong.

## [v0.13.0] - 2026-08-06

### Security
- **File-type secrets are materialised into a per-client `0700` directory** (`nexus-secrets-*` under the system temp directory) instead of directly into the shared temp directory, so a file left behind by a process that exited without `Close` sits inside a directory no other local user can enter. The directory is created lazily on the first file-type secret - a client with none leaves nothing on disk - and `Close` removes it with everything in it. The file name keeps its SHA-256-derived `nexus-<keyhash>-<valuehash>` shape and no longer carries a per-client instance id; the directory's random suffix is what keeps clients apart, across processes as well as within one. Anyone who logged or asserted on the previous flat `os.TempDir()` path shape sees new paths - read them from `GetSecretFilePath`.
- **A `Sync` called on a closed client no longer touches the disk.** Materialisation refuses to run after `Close`, so misuse of a closed client cannot re-create a secret file that nothing would ever remove.

### Documentation
- **`Close` documents that it is the only cleanup point for materialised file-type secrets.** Go runs nothing on `os.Exit`, finalizers are not guaranteed to run before termination, and a library must not install a signal handler - installing one would change how the whole application responds to Ctrl-C - so the SDK deliberately has no exit backstop. Files left behind by an abrupt exit are `0600` inside a `0700` directory and remain unreadable by other local users.
- The README's API reference now covers `GetSecretFilePath` and the on-disk contract of file-type secrets.

## [v0.12.0] - 2026-07-31

### Breaking
- **A boolean OpenFeature evaluation with a targeting key now performs a network call and returns per-user results.** A consumer who has been passing a `targetingKey` - harmlessly ignored until now - starts getting targeted values. If uniform results are wanted, pass an evaluation context without a targeting key.
- **An OpenFeature boolean evaluation of a flag that is not in the snapshot returns `FLAG_NOT_FOUND`** instead of resolving the caller's default with the `STATIC` reason. A mistyped flag key used to be indistinguishable from a flag deliberately turned off.
- **`EvaluateAB`'s `attributes` parameter is `map[string]string`** (was `map[string]any`). The endpoint accepts a string-to-string map and cohort conditions compare attribute values as strings with `eq` / `neq` / `in`, so a number or a boolean was rejected with `400` - the wider type described a capability the service does not have. Convert the value yourself and you control exactly which textual form the cohort rule is compared against; no conversion the SDK could apply would be lossless, since `9007199254740993` does not survive a `float64` and a JSON null or array has no form the service matches.

### Added
- **The OpenFeature provider evaluates boolean flags per user.** When the `EvaluationContext` carries a targeting key, the provider resolves the flag through the AB Testing add-on, so the flag's rollout percentage and cohort rules apply to that identity; without a targeting key it reads the synced snapshot as before. One request serves every flag the snapshot knows for that user, results are memoised for 30 s per user and flag, and concurrent evaluations for one user coalesce into a single request - configurable with `WithTargetingTTL`, `WithMaxTargetingKeys` and `WithLogger`. A failed targeted request serves the snapshot value with the `STALE` reason rather than an error, because an error resolution makes the OpenFeature SDK return the caller's default; a project without the add-on gets `STATIC` from the snapshot and is retried after five minutes. Cohort attributes are compared as strings, so a non-string context attribute is left out and reported through the provider's logger rather than converted.
- **`FindFlag(key string) (value bool, ok bool)`** reports the flag's `is_active` state together with whether the flag is in the cache at all. `GetFlag` collapses "absent" and "present and off" into one boolean, which is not enough for a caller that has to tell them apart - an OpenFeature provider reporting `FLAG_NOT_FOUND`, or code deciding whether a targeted evaluation is worth a request. `GetFlag` is now expressed in terms of it, so the two cannot drift.

### Fixed
- **Both sub-modules now require the core version they are released with.** `openfeature` and `wifaws` each carry `replace gitlab.com/westyx/nexus/sdk/go => ../` so they build from a clean checkout, and a replace is ignored in a dependency - so a consumer resolves the core from the proxy at whatever version the `require` line names, while every local build, test and lint here passes through the replace and never sees a stale one. Two CI jobs now keep the two in agreement: one asserts on a tag that the released version is the version the sub-modules require, and one builds each sub-module with the replace removed so the core comes from the proxy.
- **The README's OpenFeature install line pointed at `openfeature/v0.8.0`**, two minor versions behind the published module, and the integration section stated that Nexus has no per-user flag targeting. Both corrected; the install line now uses `@latest`, which cannot go stale.

## [v0.11.0] - 2026-07-28

A correctness, security and packaging release. The breaking changes are listed first;
each is a one-line edit at the call site and the README carries a migration table.

### Breaking
- **The `aws_iam` WIF provider moved to `gitlab.com/westyx/nexus/sdk/go/wifaws`** and is now selected through `WIFConfig.ExchangePayload` instead of `Provider`. Go has no optional dependencies, so with the SigV4 signer in the core module every consumer's build carried `aws-sdk-go-v2`. The core module now has no dependencies at all. `Provider: "aws_iam"` returns an error naming the module and the replacement. `WIFConfig.AWSRegion` is removed - use `wifaws.Config.Region`.
- **`Config.Logger` is a `*slog.Logger`.** The `nexus.Logger` interface and `NoopLogger` are removed. Records carry structured attributes plus a `component` field (`client` / `stream` / `wif`). Any backend works: zap, zerolog and logrus all provide an `slog.Handler`.
- **Config numbers are `json.Number`, not `float64`.** `float64` cannot represent an integer above 2^53 exactly, so an id or an amount in minor units was altered on the way through. Assert `json.Number` and call `Int64()` / `Float64()`, or use the new `GetConfigAs`.
- **The SSE stream is no longer bound to the context passed to `NewClient`.** That context now bounds construction only. Call `Close` to end a client; a client left open keeps its stream open.
- **The minimum Go version is 1.25** (was `1.26.1`). The `go` directive is a hard floor for every consumer, transitively, and Go supports the two newest majors - naming a patch release of the newest one excluded everyone on 1.25.
- **OpenFeature `IntEvaluation` returns `TYPE_MISMATCH` for a non-integral or out-of-range number** instead of truncating it. A value of `3.7` used to resolve as `3` with `StaticReason`.

### Added
- **`GetConfigAs[T]`** decodes a config value into a caller-supplied type from the exact bytes the backend sent.
- **`StreamConnected()`** reports whether the SSE stream is currently delivering live updates.
- **`Config.StreamIdleTimeout`** (default 90 s) bounds how long the SSE reader waits for any line, event or keepalive, before treating the connection as dead.
- **`ExchangePayloadFunc` and `WIFConfig.ExchangePayload`** for providers whose credential is not an OIDC token.

### Security
- **File-type secrets are created `0600`**, with the mode applied at creation rather than by a chmod afterwards, and opened `O_EXCL` plus `O_NOFOLLOW` where the platform has it. `os.WriteFile` applies its mode only when it creates the file - on an existing one it truncates without changing permissions - so a file already at the target path could receive the secret at its own looser mode. If you materialise file-type secrets on a shared host, rotate them after upgrading.
- **Each client scopes its secret paths with a random instance id**, so two clients holding the same secret get separate files and one client's `Close` cannot remove a path another is still handing out. The paths live in the shared temp directory, so this applied across processes, not only within one.
- **Every JSON response the SDK decodes is size-bounded** (1 MiB). `/v1/sync` and `/v1/flags/evaluate-ab` had no limit.
- **`govulncheck` runs in CI**, along with `gosec`, `errorlint`, `bodyclose`, `noctx`, `contextcheck`, `nilerr`, `usetesting`, `copyloopvar`, `durationcheck`, `unconvert`, `wastedassign` and `misspell`. The audit that added it found nine reachable standard-library vulnerabilities, including an authentication bypass in `crypto/x509`, all fixed in Go patch releases after the one the module declared.

### Fixed
- **A panicking observer callback no longer terminates the process.** Every callback goes through one guard that recovers and logs the hook name with a stack trace. A panic can only be recovered on the goroutine that raised it, and these callbacks run on a goroutine the SDK starts - so there was no way for a consumer to intervene. A shape test fails the build if any call site bypasses the guard.
- **A silently dropped SSE connection is detected.** A read on a black-holed connection has no deadline of its own, so the SDK could report a healthy stream indefinitely while receiving nothing. The idle deadline resets on every line, keepalives included, and a timeout is reported as a transport error so the reconnect path runs.
- **The background refresh backs off after a failure** (1 s doubling to 60 s, reset on any success including a 304). `Sync` advances the cache clock only on success, so the retry rate used to be a function of how often the application read rather than anything the SDK chose.
- **`TTL` and `SSEReconnectCooldown` are validated at construction**, with the offending value and index named, rather than clamped at the point of use. `TTL: 60` - a bare number, meaning 60 nanoseconds - is now rejected.
- **Non-2xx response bodies are drained** so the connection can be reused, and 429 maps to `ErrRateLimited` consistently across `/v1/sync`, `/v1/flags/evaluate-ab` and the write endpoints.
- **The `aws_iam` STS endpoint respects the AWS partition** - `cn-*` regions use `amazonaws.com.cn`, which the previous single-suffix host never resolved for.
- **`awsconfig.LoadDefaultConfig` receives the caller's context** instead of `context.Background()`, so a deadline on `NewClient` bounds the EC2 IMDS region probe.
- **`ensureFresh` uses `errors.Is` / `errors.As`** rather than `==` and a type assertion, so wrapping either sentinel cannot silently turn the quiet path into error-log noise.
- **The SDK builds its own `http.Transport`** rather than inheriting the process-global `http.DefaultTransport`, so its long-lived stream does not share a connection pool with the rest of the application; the stream transport additionally sets `ResponseHeaderTimeout`. `Close` releases the idle connections of clients the SDK owns.
- **`GetFlag`'s README example** showed a single-argument call that does not compile, and the configs section claimed public keys see only configs "marked public server-side" - a property removed from Nexus in May 2026. Both corrected.

### Changed
- **The sub-modules resolve the core from the working tree.** `openfeature` required the core at `v0.8.0` and had no replace, so its tests validated a core three releases old rather than the code beside them. Both sub-modules now carry a filesystem `replace` pointing at the repository root. A replace applies only in the main module and is ignored in dependencies, so consumers resolve the required version from the proxy exactly as before.
- **The core module declares no requirements at all.** Removing the AWS signer left its `require` block behind, so consumers would still have downloaded fourteen AWS modules the SDK no longer imports. `lint:tidy` now fails if `go.sum` is non-empty, which is the check that keeps the split meaningful.
- **CI runs the suite on Go 1.25 and 1.26** and covers all three modules; `lint:tidy` fails if any module's `go.mod` is not tidy.

### Tests
- 103 → 133 tests across the three modules (106 core, 23 openfeature, 4 wifaws). One regression test per fixed defect, plus two shape guards: an AST walk that fails if any file outside `observer.go` calls an observer method directly, and a check that an SDK-built client never uses `http.DefaultTransport`.

## [v0.10.1] - 2026-07-10

### Fixed
- **Config reads are now deep-copied** - `GetConfig` and `GetAllConfigs` return a deep copy of object- and array-typed config values. Previously they returned the cached reference, so a caller mutating a nested `map[string]any` / `[]any` mutated the shared snapshot and could race a concurrent background `Sync` (a hard `concurrent map read and map write`). Scalar values were and remain safe. Callers no longer have to treat returned objects as read-only for safety.
- **Background work is scoped to the client lifetime** - the TTL-refresh sync and the pre-emptive WIF session refresh now run on a client-lifetime context and are skipped once `Close` has been called. A closed client no longer starts new background syncs, and `Close` cancels any in-flight one instead of letting it run on `context.Background()`.
- **`Close` no longer leaks secret files** - `Close` now cancels background workers and waits for them to finish before removing materialised `file`-type secret temp files. This closes a window where a background `Sync` racing `Close` could re-create a secret file on disk after cleanup, leaving orphaned secret material behind.

### Changed
- **Lint is enforced in CI** - added a committed `.golangci.yml` and a `lint` stage (`golangci-lint`, pinned) to the pipeline, covering both the root module and the `openfeature/` submodule; the test stage now also runs the `openfeature/` submodule. The tree is lint-clean (`errcheck`, `govet`, `ineffassign`, `staticcheck`, `unused`).

### Tests
- Deep-copy contract tests for `GetConfig` / `GetAllConfigs` (nested object + array mutation isolation), a closed-client "no background sync" test, a `Close` temp-file cleanup + no-recreate test, and a concurrent Close-vs-reads stress test (all under `-race`).

## [v0.10.0] - 2026-07-05

### Changed
- Version alignment across the Westyx Nexus SDK suite.

## [v0.9.0] - 2026-07-03

### Added
- **`aws_iam` WIF provider (AWS IAM Caller Identity)** - authenticates non-EKS AWS compute (ECS/Fargate, Lambda, plain EC2) that has IAM credentials but no OIDC token. The SDK SigV4-signs an STS `GetCallerIdentity` request (never sent to AWS) with the `X-Nexus-Server-ID` header inside the signature and posts it to `/v1/auth/token-exchange` as `{"provider":"aws_iam","aws_sts_request":...}`; Nexus replays it against a pinned STS endpoint and matches the caller's IAM role against an `aws_iam` trust policy. The signed `X-Nexus-Server-ID` is the service's own `BaseURL` host, verified by the backend against the host the exchange arrived on - so a captured request is valid for that one service only, and there is nothing to configure. New `WIFConfig` field: `AWSRegion` (optional). Not auto-detected - select `Provider: "aws_iam"` explicitly. Adds the `aws-sdk-go-v2` config/signer dependency.
- **Azure Workload Identity (AKS) support** - the `azure` provider now prefers the projected federated token file (`$AZURE_FEDERATED_TOKEN_FILE`) when present, before falling back to IMDS. Auto-detection probes the file too.

### Security
- **`BaseURL` must be `https://`** - `NewClient` now rejects plain-http base URLs (loopback/localhost excepted) so API keys, OIDC tokens, and session JWTs can never travel in cleartext.
- **Azure IMDS audience validation (audit F-1A)** - the IMDS path refuses the generic default audience (`westyx-nexus`) with a clear error; Azure AD rejects it as a resource, so `Audience` must be the app registration's Application ID URI (`api://<client-id>`).
- **Token-exchange response read is bounded** (1 MiB).

### Fixed
- **AWS auto-detection stats the token file** - a stale `AWS_WEB_IDENTITY_TOKEN_FILE` env var pointing at a missing file no longer selects the `aws` provider only to fail at refresh time.

### Tests
- New WIF unit suite: per-provider token sources (headers, audience/resource query, file reads), auto-detect dispatch, the Azure F-1A audience guard, the signed `aws_iam` payload (asserts `x-nexus-server-id` is inside `SignedHeaders`), and https enforcement.

## [v0.8.0] - 2026-06-16

### Added
- `openfeature/` sub-module (`gitlab.com/westyx/nexus/sdk/go/openfeature`): OpenFeature provider wrapping an existing `*nexus.Client`. Supports `BooleanEvaluation`, `StringEvaluation`, `FloatEvaluation`, `IntEvaluation`, `ObjectEvaluation`. `EvaluationContext` is not supported - Nexus has no per-user targeting.

## [v0.5.1] - 2026-06-03

### Security
- Response body removed from all error messages (Sync 429, Sync unexpected status, WIF token exchange, EvaluateAB 403 and unexpected status) to prevent credential leakage to external telemetry.
- Temp file paths for `file`-type secrets now hash both the key name and value with SHA-256; the secret key name is no longer visible on the filesystem.
- Error logs in `materialiseFileSecrets` no longer include the secret key name.

### Fixed
- `Close()` now cancels the `RunStream` goroutine that was started by `NewClient`. Callers no longer need to cancel the parent context explicitly to stop the stream goroutine.
- CI trigger regex hardened with `$` end anchor to prevent malformed semver tags from triggering the test pipeline.
- CI now also runs tests on merge request events (previously only on `main` push and semver tags).
- Removed unused `session.expired()` method (`expiringSoon(0)` is equivalent).

### Breaking changes
None.

## [v0.5.0] - 2026-06-01

### Added
- `SetSecret(ctx, key, value string) error` - creates or updates a secret by key (SK key only; POST /v1/secrets)
- `DeleteSecret(ctx, key string) error` - deletes all versions of a secret by key (SK key only; DELETE /v1/secrets/:key)
- `DeleteSecretVersion(ctx, key string, version int) error` - deletes a specific version of a secret (SK key only; DELETE /v1/secrets/:key?version=N)
- `ErrRateLimited` sentinel - returned on 429 Too Many Requests from write endpoints (outside the quarantine flow)
- All write methods return `ErrPublicKeyRestricted` when called with a public key (`wxp_`)

## [v0.4.0] - 2026-05-28

### Changed
- Path prefix updated from `/api/v1/` to `/v1/` for all endpoints (sync, stream, token-exchange, evaluate-ab)
- Added `QuarantinedError` returned when server responds with 429 + quarantine body
- Added `OnQuarantined(reason string, expiresAt time.Time)` to `StreamObserver` interface
- Stream: on quarantine, SDK sleeps until `ExpiresAt` then reconnects without incrementing failure counter
- Sync: quarantine guard prevents background refresh until `ExpiresAt` elapses
- Removed deprecated `IsPublic` field from `ConfigEntry`

## [v0.3.1] - 2026-05-13

### Added
- The SSE stream now honors the `Retry-After` header on 429 responses: when the header is present and parseable, the SDK waits the indicated duration (clamped to 5–300 seconds), emits `OnFallback(FallbackReasonRateLimited)`, and reconnects automatically without incrementing the transport-failure counter.
- When the 429 response has no parseable `Retry-After` header, the historical terminate-on-429 + TTL-polling fallback behaviour is preserved.

## [v0.3.0]

- AB testing batch evaluation, file-type secrets.

## [v0.2.0]

- Workload identity (WIF), observer hooks, 402 billing, service kind, split HTTP clients.

## [v0.1.0]

- Initial Go SDK release.
