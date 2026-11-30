// Package nexus provides the official Go SDK for the Westyx Nexus platform.
//
//	import nexus "github.com/westyxdev/nexus-sdk-go"
//
// Westyx Nexus is a centralized infrastructure node for secrets, feature flags,
// and service configurations. This SDK consumes the Nexus Service API using a
// single bulk sync endpoint, providing a fast, thread-safe, TTL-based local cache.
//
// # Quick start
//
//	client, err := nexus.NewClient(ctx, nexus.Config{
//	    BaseURL: "https://blue-ocean-a5rx7.westyx.dev",
//	    APIKey:  "wxs_abc123...",
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	val, ok := client.GetConfig("database.url")
//	secret, err := client.GetSecret("stripe.key")
//	enabled := client.GetFlag("new.checkout", false)
//
// With BaseURL empty, NewClient reads the endpoint from WESTYX_SERVICE_ENDPOINT
// (ServiceEndpointEnv), which `westyx dev run` sets.
//
// # Authentication
//
// Two flows are supported:
//
//   - Static API key - pass APIKey on the Config. The SDK injects
//     X-Nexus-API-Key on every request.
//   - Workload Identity Federation - pass WIF on the Config. The SDK
//     exchanges a workload OIDC token (Kubernetes / AWS / GCP / Azure
//     auto-detected) for a Nexus session JWT and uses Authorization: Bearer.
//     On a developer machine set up with "westyx dev setup", the developer
//     provider is found the same way and supplies a session the CLI already
//     obtained, with no exchange. See WIFConfig.
//
// In both cases the SDK transparently handles Double-Gate authentication:
//   - The Host header is set from the slug in BaseURL, satisfying the backend's
//     subdomain isolation check.
//   - Either X-Nexus-API-Key or Authorization: Bearer is injected, depending
//     on the configured auth flow.
//
// # Key types
//
//   - wxs_... (Secret Key): full access - configs, secrets, and flags.
//   - wxp_... (Public Key): restricted - public configs and flags only.
//     Calling GetSecret with a wxp_ key returns ErrPublicKeyRestricted.
//
// # Service kind
//
// Every service has a kind: "frontend" or "backend". Frontend services are
// designed to be consumed by browser bundles and must not hold secrets.
// Calling GetSecret on a frontend service returns ErrServiceKindMismatch
// regardless of the key type.
//
// # Caching
//
// On NewClient, a blocking Sync() populates the cache. Subsequent data requests
// are served from memory. When the TTL expires (default: 60 s), a background
// goroutine refreshes the cache while stale data continues to be served.
// The ETag / 304 Not Modified protocol is used to minimise bandwidth.
//
// # SSE live updates
//
// NewClient opens a persistent SSE connection on a goroutine the client owns, and
// Close stops it; there is nothing to start. Every change event triggers a full
// sync, so the cache is updated within milliseconds of a change - events arriving
// in a burst share one sync. After 3 consecutive transport errors the SDK falls
// back to TTL polling and reconnects on the cooldown schedule; a connection counts
// as recovered only once it has stayed up for 30 seconds.
//
// # Holds
//
// When the backend refuses - a quarantine, an emergency lockdown, an environment
// switched off, an unpaid invoice, a key or service it does not recognise, a
// deleted tenant - the client holds its background work (the TTL refresh, stream
// reconnects and stream-triggered syncs) and keeps serving the cache. HaltReason
// names the hold. A quarantine lasts until its expiry, every other hold five
// minutes, after which one background request probes again; any successful sync
// clears every hold. During a quarantine or a lockdown, Sync, EvaluateAB and the
// secret writes are refused without a request and return the hold's error.
//
// # Observer hooks
//
// Pass a StreamObserver via Config.Observer to receive structured callbacks
// for every SSE lifecycle transition (OnConnected / OnDisconnected / OnEvent /
// OnReconnectAttempt / OnFallback / OnQuarantined). The observer is opt-in;
// when unset the SDK uses NoopStreamObserver at zero overhead. See
// StreamObserver for the contract.
//
// # Billing
//
// If the backend returns 402 Payment Required (the tenant has overdue invoices),
// the SDK serves the last cached snapshot and holds background refresh to one
// attempt every five minutes. The call that received it returns ErrBilling and
// BillingOverdue reports true until a sync succeeds - the client recovers on its
// own once the invoices are settled, with no explicit Sync call required.
//
// # Shutdown
//
// Close stops every goroutine the client started, removes the files of file-type
// secrets and releases the connections the SDK opened. It is safe to call from any
// number of goroutines; each call returns once the shutdown has finished.
package nexus
