package nexus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultTTL = 60 * time.Second
	// minTTL exists to catch a missing time unit, which is the realistic TTL
	// mistake in Go: TTL: 60 compiles and means 60 nanoseconds, not 60 seconds.
	// Every such slip lands far below a millisecond, so the floor rejects it while
	// leaving a deliberately short TTL usable.
	minTTL          = 1 * time.Millisecond
	syncPath        = "/v1/sync"
	headerAPIKey    = "X-Nexus-API-Key" //nolint:gosec // G101: an HTTP header name, not a credential
	headerAuth      = "Authorization"
	bearerPrefix    = "Bearer "
	headerETag      = "ETag"
	headerIfNoMatch = "If-None-Match"
	keyTypeSK       = "sk"
	keyTypePK       = "pk"
	keyTypeWIF      = "wif"

	// ServiceKindFrontend marks a service whose configs/flags are intended to be
	// embedded in browser bundles. Reading secrets on a frontend service is
	// rejected with ErrServiceKindMismatch.
	ServiceKindFrontend = "frontend"
	// ServiceKindBackend marks a service that runs server-side and may hold
	// secrets.
	ServiceKindBackend = "backend"

	// maxResponseBytes bounds every JSON response the SDK decodes. The backend's
	// own payloads are orders of magnitude smaller; the limit exists so a
	// malfunctioning or hostile endpoint cannot grow the SDK's memory without
	// bound.
	maxResponseBytes = 1 << 20

	// errorBodyBytes is how much of a non-2xx body the SDK reads - enough to
	// recognise a quarantine payload, little enough to be free.
	errorBodyBytes = 4096

	// syncBackoffInitial and syncBackoffMax bound the retry delay after a failed
	// background sync. Sync only advances the cache clock on success, so without
	// a floor every read would start another attempt the moment the previous one
	// finished, and a failing backend would take a continuous request stream.
	syncBackoffInitial = 1 * time.Second
	syncBackoffMax     = 60 * time.Second

	// defaultStreamIdleTimeout is how long the SSE reader waits for any line -
	// event or keepalive - before treating the connection as dead. The backend
	// sends a keepalive comment every 30 s, so this is three missed keepalives.
	defaultStreamIdleTimeout = 90 * time.Second
)

// Config holds the configuration for a Nexus client.
type Config struct {
	// BaseURL is the full service endpoint URL, e.g.
	// "https://blue-ocean-a5rx7.westyx.dev".
	// The slug in the host is extracted automatically and injected as the
	// Host header on every request (Double-Gate requirement).
	// When empty, the SDK reads ServiceEndpointEnv.
	BaseURL string

	// APIKey is the service-specific SDK key.
	// Prefix wxs_ grants full access (configs, secrets, flags).
	// Prefix wxp_ grants restricted access (public configs and flags only).
	// Legacy keys without a prefix are treated as sk-level.
	//
	// APIKey is required unless WIF.Enabled is true. When both an APIKey and
	// WIF are configured, the SDK prefers WIF and uses APIKey only as a
	// fallback when the token exchange cannot be reached or fails on the server
	// side (a transport error or a 5xx). A refusal from the exchange - 401, 403,
	// 404, 410, 423 or a quarantine - is returned as it is, never hidden behind
	// the key. The key must be exactly as issued: whitespace or a control
	// character is refused by NewClient.
	APIKey string

	// TTL is how long the in-memory cache is considered valid before a background
	// refresh is triggered. Zero selects the 60-second default.
	//
	// A negative TTL, or one under a millisecond, is rejected by NewClient. The
	// floor is there to catch a missing time unit - TTL: 60 compiles and means 60
	// nanoseconds - rather than to police a deliberately short TTL.
	TTL time.Duration

	// Logger receives the SDK's diagnostic output. Records carry structured
	// attributes and a "component" attribute naming the subsystem ("client",
	// "stream" or "wif"), so output can be filtered and aggregated without
	// parsing message text.
	//
	// Nil discards all output. Any logging backend works: zap, zerolog and
	// logrus all provide an slog.Handler.
	//
	// Secret values are never logged - not as a message and not as an attribute.
	// Key names are not values and may appear.
	//
	// With a nil Logger, setting the environment variable named by
	// LogStartupEnv to "1" writes the startup summary - the names of the configs,
	// secrets and flags the first sync delivered - to standard error.
	Logger *slog.Logger

	// DisableSyncErrorLog turns off the Warn record logged for each resource the
	// server leaves out of a sync (see Client.SyncErrors) the first time it appears.
	DisableSyncErrorLog bool

	// StreamIdleTimeout is how long the SSE reader waits for any line - an event
	// or a keepalive comment - before it treats the connection as dead and
	// reconnects. Zero selects the 90-second default, which is three missed
	// keepalives at the backend's 30-second interval. A negative value disables
	// the check, which means a connection dropped without a TCP close is never
	// noticed; do that only in tests.
	StreamIdleTimeout time.Duration

	// HTTPClient is used for short-lived requests - /v1/sync, the WIF
	// /v1/auth/token-exchange call, evaluate-ab and the secret writes. The
	// supplied client MAY have a request-level total timeout configured.
	// Defaults to a client with a 10 s timeout.
	//
	// The SDK works on copies: its own redirect refusal replaces CheckRedirect,
	// and Jar is not used, so the client keeps its cookies for the rest of the
	// application and none of them reach Nexus. The streaming client is derived
	// from the copy with Timeout cleared so a long-lived SSE connection is not
	// killed by the consumer's request timeout; Transport, proxy and TLS
	// settings are inherited.
	HTTPClient *http.Client

	// WIF configures Workload Identity Federation. When non-nil and Enabled,
	// the SDK exchanges a workload OIDC token for a Nexus session JWT and
	// uses Authorization: Bearer instead of X-Nexus-API-Key. See WIFConfig.
	WIF *WIFConfig

	// Observer receives structured callbacks for SSE lifecycle events. When
	// nil, NoopStreamObserver is used. See StreamObserver for the contract.
	Observer StreamObserver

	// SSEReconnectCooldown sets the schedule for reconnecting the SSE stream
	// after it falls back to TTL polling due to consecutive transport errors or
	// rate-limiting without a Retry-After header. Unit: minutes.
	//   - nil (default): exponential [5, 10, 20, 40, 60] minutes
	//   - []int{10}: fixed 10-minute interval
	//   - []int{1, 2, 5}: custom ascending schedule (stays at last value)
	//
	// The schedule is resolved once, by NewClient. Every entry must be between 1
	// and 1440 minutes, and a non-nil empty slice is an error rather than a
	// silent fall-back to the default - a schedule the SDK quietly rewrote would
	// look accepted while behaving differently from what was written.
	SSEReconnectCooldown []int

	// ClosedNetwork routes Nexus HTTP, SSE, and token-exchange traffic through
	// http://127.0.0.1:<ProxyPort> unless ProxyURL or WESTYX_PROXY_URL overrides
	// it. When nil, NewClient reads ClosedNetworkEnv. Explicit false disables
	// the Nexus proxy even when environment variables are set, and conflicts with
	// an explicit ProxyURL. Requires an https:// BaseURL and cannot be combined
	// with a custom HTTPClient.
	ClosedNetwork *bool

	// ProxyPort overrides the loopback port used in closed-network mode. When
	// nil, NewClient reads ProxyPortEnv, defaulting to DefaultProxyPort (24790).
	// Always validated to be in 1..65535 even when proxy mode is disabled.
	ProxyPort *int

	// ProxyURL overrides the Nexus HTTP/1.1 CONNECT proxy URL (e.g.
	// "http://wxnet-sidecar:24790"). When empty, NewClient reads ProxyURLEnv.
	// Only http:// without userinfo, query, fragment, or path (other than "/")
	// is accepted. Setting ProxyURL implicitly enables proxy mode, requires an
	// https:// BaseURL, and cannot be combined with a custom HTTPClient.
	ProxyURL string

	// CACertFile is a path to a PEM bundle of additional root CA certificates
	// appended to the system pool for verifying Nexus TLS certificates. When
	// empty, NewClient reads CACertEnv. Usable standalone without a proxy, and
	// cannot be combined with a custom HTTPClient.
	CACertFile string

	// testPollingSchedule bypasses SSEReconnectCooldown and its one-minute floor
	// so the package's own tests can exercise reconnects without waiting minutes.
	// Unexported, so it is unreachable from outside this package, and scoped to a
	// single client rather than to a package variable - a mutable global would be
	// shared by every concurrently running test.
	testPollingSchedule []time.Duration

	// testDevCredentialsDir overrides the OS config directory the developer WIF
	// provider reads, so the package's own tests can exercise it without touching
	// the machine's real one. Unexported, so it is unreachable from outside this
	// package.
	testDevCredentialsDir string

	// testBillingRetryInterval overrides billingRetryInterval so the package's
	// own tests can exercise the post-402 throttle-and-retry without waiting
	// five real minutes. Unexported, so it is unreachable from outside this
	// package.
	testBillingRetryInterval time.Duration

	// testNow replaces time.Now for the client's own time decisions in the
	// package's own tests.
	testNow func() time.Time

	// testStartupOutput replaces standard error for the startup summary in the
	// package's own tests, per client rather than through a package variable.
	testStartupOutput io.Writer
}

// syncSnapshot is the in-memory, decoded representation of a /sync response.
type syncSnapshot struct {
	keyType string
	configs map[string]configEntry
	secrets map[string]secretEntry
	flags   map[string]flagEntry
	errors  []SyncError
	// filePaths maps each materialised file-type secret to its file, published
	// with the snapshot so the two are never seen out of step.
	filePaths map[string]string
}

// SyncError is a resource the server did not deliver on the last sync that
// carried data, as GET /v1/sync reports it in "errors". It never carries a value.
type SyncError struct {
	// Code is "secret_not_set" or "config_unresolved_secret"; treat others as opaque.
	Code string `json:"code"`
	// ResourceType is "secret" or "config".
	ResourceType string `json:"resource_type"`
	// Key is the key of the resource that was left out.
	Key string `json:"key"`
	// Secret is, for config_unresolved_secret, the secret reference that did not resolve.
	Secret string `json:"secret,omitempty"`
	// Detail is the server's human-readable explanation.
	Detail string `json:"detail"`
}

// Internal JSON types - mirror the Nexus backend /sync response schema exactly.

type syncResponse struct {
	SyncedAt    time.Time              `json:"synced_at"`
	KeyType     string                 `json:"key_type"`
	ServiceKind string                 `json:"service_kind"`
	Configs     map[string]configEntry `json:"configs"`
	Secrets     map[string]secretEntry `json:"secrets"`
	Flags       map[string]flagEntry   `json:"flags"`
	Errors      []SyncError            `json:"errors"`
}

// configEntry holds one config value twice: decoded for GetConfig, and as the
// exact bytes off the wire for GetConfigAs.
//
// Keeping the raw bytes lets GetConfigAs decode straight into the caller's type
// with no re-marshal round trip, and it is what makes exact numeric round trips
// possible for types the decoded form cannot represent.
type configEntry struct {
	Value  any             `json:"value"`
	Raw    json.RawMessage `json:"-"`
	Source string          `json:"source"`
}

// UnmarshalJSON decodes a config entry, keeping the value's raw bytes and
// decoding numbers as json.Number rather than float64.
//
// The default decoding of a JSON number into an any is float64, which silently
// changes any integer above 2^53 - an id or an amount in minor units comes back
// wrong with no error anywhere. json.Number preserves the exact decimal text and
// converts on request, reporting an error instead of guessing.
func (e *configEntry) UnmarshalJSON(data []byte) error {
	var wire struct {
		Value  json.RawMessage `json:"value"`
		Source string          `json:"source"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	e.Source = wire.Source
	e.Raw = wire.Value
	if len(wire.Value) == 0 {
		e.Value = nil
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(wire.Value))
	dec.UseNumber()
	return dec.Decode(&e.Value)
}

// SecretType names the storage type for a secret value.
//
// "text" (the default) means the value is a plain string returned via
// GetSecret. "file" means the value is file content (PEM cert, JSON key, …)
// that the SDK additionally writes to a temp file on every sync; the path is
// exposed via GetSecretFilePath.
const (
	SecretTypeText = "text"
	SecretTypeFile = "file"
)

type secretEntry struct {
	Value   string `json:"value"`
	Version int    `json:"version"`
	// Type is "text" or "file". An empty string is treated as "text" for
	// backwards compatibility with backends that don't yet emit the field.
	Type   string `json:"type"`
	Source string `json:"source"`
}

type flagEntry struct {
	IsActive bool   `json:"is_active"`
	Source   string `json:"source"`
}

// Client is the Nexus SDK client.
//
// It maintains a thread-safe, TTL-based local cache of the service's configs,
// secrets, and feature flags. All data is populated via a single bulk call to
// GET /v1/sync. Individual per-key endpoints are not used.
//
// Create a Client with NewClient. Do not copy a Client after first use.
type Client struct {
	baseRoot         string // BaseURL with trailing slash trimmed; used to build secondary-endpoint URLs.
	syncURL          string
	streamURL        string
	tokenExchangeURL string
	host             string
	apiKey           string
	keyType          string
	ttl              time.Duration
	httpClient       *http.Client // short-request client (sync, token-exchange)
	streamClient     *http.Client // long-lived SSE client (Timeout=0)
	observer         StreamObserver

	// ownsClients is true when the SDK built the HTTP clients itself, in which
	// case Close may release their idle connections. A consumer-supplied client
	// belongs to the consumer and is left alone.
	ownsClients bool

	// log is the client-scoped logger; streamLog and wifLog are its per-subsystem
	// children. All three are non-nil.
	log       *slog.Logger
	streamLog *slog.Logger
	wifLog    *slog.Logger

	// pollingSchedule is the resolved SSE reconnect schedule. NewClient validates
	// and converts Config.SSEReconnectCooldown once, so no code path re-derives
	// or silently rewrites it.
	pollingSchedule []time.Duration

	// streamIdleTimeout bounds how long the SSE reader waits for any line before
	// declaring the connection dead. Zero disables the check.
	streamIdleTimeout time.Duration

	// WIF state - wif is nil when WIF is not in use. exchangeTarget names this
	// client's service and is handed to every ExchangePayloadFunc on refresh.
	wif            *wifSource
	exchangeTarget ExchangeTarget

	mu       sync.RWMutex
	snapshot syncSnapshot
	etag     string
	syncedAt time.Time
	kind     string

	// syncMu serialises concurrent background sync goroutines so that at most
	// one refresh is in flight at any given time, and guards the failure backoff
	// below.
	syncMu    sync.Mutex
	isSyncing bool

	// syncSlot holds one token while a Sync fetches and applies a response, so a
	// caller's Sync, the TTL refresh and a stream-triggered one never overlap and an
	// older response cannot replace a newer one. A channel rather than a mutex, so
	// a waiting caller still honours its context.
	syncSlot chan struct{}

	disableSyncErrorLog bool

	// syncFailures counts consecutive background sync failures and
	// nextSyncNotBefore is the earliest time another attempt may start. Sync
	// advances the cache clock only on success, so without this floor a failing
	// backend would receive a new request from every read as soon as the previous
	// attempt finished. Both are reset by any success, including a 304.
	syncFailures      int
	nextSyncNotBefore time.Time

	// sessionMu guards the WIF session, the refresh in flight and the time of the
	// last forced renewal. It is never held across I/O: callers wait on the
	// flight's channel instead, so a waiter can give up on its own context.
	sessionMu     sync.Mutex
	session       *session
	flight        *refreshFlight
	lastForced    time.Time
	lastRejection time.Time

	// fileMu guards fileDir and fileDigests. Held briefly during sync
	// (write/replace) and during Close (cleanup), independently of the cache
	// RWMutex so we don't hold the cache lock across disk I/O.
	fileMu sync.Mutex
	// fileDir is this client's private 0700 directory holding materialised
	// file-type secrets. Created lazily on the first file-type secret, so a
	// client that never sees one leaves nothing on disk; "" until then. Its
	// random suffix is what keeps clients apart - in this process and in any
	// other process on the host. Removed by Close.
	fileDir string
	// fileDigests holds the SHA-256 of each materialised value, in memory only,
	// so an unchanged value is not rewritten. Never logged, never in a name.
	fileDigests map[string][32]byte

	// streamCancel cancels the context that was passed to the runStream
	// goroutine started by NewClient. Close calls it so callers don't need
	// to cancel the parent context explicitly to stop the goroutine.
	streamCancel context.CancelFunc

	// bgCtx scopes the background TTL-refresh sync and pre-emptive session
	// refresh to the client's lifetime. It is derived from context.Background
	// (deliberately decoupled from the caller's NewClient context, which may be
	// request-scoped) and cancelled by Close via bgCancel, so a background
	// refresh in flight when Close runs is cancelled instead of continuing to
	// hit the network - and, crucially, cannot re-materialise temp-file secrets
	// after Close has already cleaned them up.
	bgCtx    context.Context
	bgCancel context.CancelFunc

	// bgWG tracks every goroutine the client starts; goBackground is the only
	// place that adds to it, under lifeMu, and only while the client is open.
	bgWG sync.WaitGroup
	// lifeMu orders goBackground's registrations against Close setting closed.
	lifeMu sync.Mutex
	// liveWorkers counts the goroutines goBackground started that are still running.
	liveWorkers atomic.Int64
	// closeOnce, closeErr: every Close call waits for one shutdown and shares its result.
	closeOnce sync.Once
	closeErr  error
	// removeAll is os.RemoveAll and writeSecretHook writes a secret file's bytes;
	// both are replaceable by the package's own tests.
	removeAll       func(string) error
	writeSecretHook func(*os.File, []byte) error

	// streamGen numbers stream connections; read is the one in progress, guarded
	// by readMu, so a callback can end exactly the connection it was about.
	streamGen atomic.Uint64
	readMu    sync.Mutex
	read      currentRead

	// streamConnected reports whether the SSE stream currently has a live
	// connection. Set when the stream reaches 200 OK, cleared when the read ends
	// for any reason.
	streamConnected atomic.Bool

	// snapshotRevision counts how many times a sync has replaced the cache's
	// contents. A 304, a stream state change and a failed attempt all leave it
	// alone, so a reader can tell a configuration change from everything else the
	// client does - which is what a wrapper holding a derived value needs in order
	// to know its value is stale.
	snapshotRevision atomic.Uint64

	// subMu guards subscribers and nextSubID.
	subMu       sync.Mutex
	subscribers map[uint64]func()
	nextSubID   uint64

	// now is time.Now, or Config.testNow. holds is the one hold state every path
	// reads; holdInterval is how long a timed hold lasts.
	now          func() time.Time
	holds        holdState
	holdInterval time.Duration

	// startupOutput receives the startup summary; nil means standard error.
	startupOutput io.Writer

	// closed is set by Close under lifeMu; a closed client starts no work.
	closed atomic.Bool
}

// ServiceEndpointEnv names the variable NewClient reads the endpoint from when
// Config.BaseURL is empty; `westyx dev run` sets it for the script's service.
const ServiceEndpointEnv = "WESTYX_SERVICE_ENDPOINT"

const (
	// ClosedNetworkEnv enables closed-network HTTP/1.1 CONNECT proxy mode when
	// Config.ClosedNetwork is nil.
	ClosedNetworkEnv = "WESTYX_CLOSED_NETWORK"
	// ProxyPortEnv overrides the loopback proxy port (1..65535) when
	// Config.ProxyPort is nil.
	ProxyPortEnv = "WESTYX_PROXY_PORT"
	// ProxyURLEnv specifies an http:// CONNECT proxy URL when Config.ProxyURL is
	// empty.
	ProxyURLEnv = "WESTYX_PROXY_URL"
	// CACertEnv specifies a PEM root CA bundle path when Config.CACertFile is
	// empty.
	CACertEnv = "WESTYX_CA_CERT"
	// DefaultProxyPort is the default loopback port for wxnet-sidecar.
	DefaultProxyPort = 24790
)

// NewClient creates and initialises a new Nexus client.
//
// It performs a blocking Sync() call to populate the local cache before
// returning. If the initial sync fails (e.g. invalid key, unreachable server),
// an error wrapping ErrSyncFailed is returned and the client must not be used.
//
// When cfg.WIF is non-nil and Enabled, the SDK first exchanges a workload OIDC
// token for a Nexus session JWT and then proceeds with the bearer-authenticated
// sync. See WIFConfig for provider semantics.
//
// # Context
//
// ctx bounds construction only: the WIF token exchange and the initial sync. It
// does not govern the client afterwards, so passing a request-scoped or
// deadline-bearing context is safe and expected. Every background activity - the
// TTL refresh, pre-emptive session refresh and the SSE stream - runs on a
// context that lives as long as the client and is cancelled by Close.
//
// Config values are validated here rather than coerced at the point of use, so a
// mistake surfaces where it was written, with the offending value named.
//
// from ctx - see "# Context" above.
//
//nolint:contextcheck // the client-lifetime context is deliberately not derived
func NewClient(ctx context.Context, cfg Config) (*Client, error) {
	settings, err := resolveConfig(cfg)
	if err != nil {
		return nil, err
	}
	u, ttl, schedule, idleTimeout := settings.url, settings.ttl, settings.schedule, settings.idleTimeout

	baseLogger := resolveLogger(cfg.Logger)

	observer := cfg.Observer
	if observer == nil {
		observer = NoopStreamObserver{}
	}

	ownsClients := cfg.HTTPClient == nil
	var httpClient *http.Client
	var transportOpts transportOptions
	if ownsClients {
		rootCAs, err := loadRootCAs(settings.caCertFile)
		if err != nil {
			return nil, err
		}
		transportOpts = transportOptions{ProxyURL: settings.proxyURL, RootCAs: rootCAs}
		httpClient = &http.Client{Timeout: 10 * time.Second, Transport: newTransport(transportOpts)}
	} else {
		// A copy, because the value belongs to the consumer: the SDK sets its own
		// redirect policy and cookie handling below and must not change the
		// behaviour of a client the application also uses elsewhere. Transport and
		// Timeout are carried over.
		clientCopy := *cfg.HTTPClient
		httpClient = &clientCopy
	}
	httpClient.CheckRedirect = refuseRedirect
	// Nexus uses no cookies. A jar inherited from the consumer would send the
	// application's cookies along with a credential and store whatever came back.
	httpClient.Jar = nil

	// Derive a streaming-safe client from the request client. The SSE connection
	// is long-lived and http.Client.Timeout is a wall-clock cap on the whole
	// request including the body, so it would kill a healthy stream at the
	// boundary; the copy zeroes it. Liveness is enforced instead by the idle-read
	// deadline in connectAndReadStream, which works no matter whose transport this
	// is. The copy preserves Transport / Jar / CheckRedirect.
	streamClientCopy := *httpClient
	streamClientCopy.Timeout = 0
	streamClient := &streamClientCopy
	if ownsClients {
		// On an SDK-owned transport, also bound the phase before the first byte:
		// a server that completes the TCP and TLS handshake and then sends no
		// response header would otherwise hold the connect open indefinitely.
		streamClient.Transport = newStreamTransport(transportOpts)
	}

	// Every error path from here on has to release what the SDK just built: the
	// transport owns a live socket and two goroutines per connection, and a
	// consumer retrying NewClient after a failed sync - which is the ordinary
	// response to one - would otherwise accumulate them until each connection's
	// idle timeout expires. A consumer-supplied client is left alone, as always.
	releaseOwned := func() {
		if ownsClients {
			httpClient.CloseIdleConnections()
			streamClient.CloseIdleConnections()
		}
	}

	base := settings.base
	target := ExchangeTarget{ServerID: u.Host, BaseURL: base}

	wif, err := resolveWIFSource(ctx, cfg.WIF, target, cfg.testDevCredentialsDir, component(baseLogger, logComponentWIF))
	if err != nil {
		releaseOwned()
		return nil, fmt.Errorf("nexus: configuring WIF: %w", err)
	}

	// The prefix verdict until the first sync reports the backend's own; a client
	// with no API key has none until then.
	keyType := ""
	if cfg.APIKey != "" {
		keyType = detectKeyType(cfg.APIKey)
	}

	holdInterval := holdDuration
	if cfg.testBillingRetryInterval != 0 {
		holdInterval = cfg.testBillingRetryInterval
	}
	now := cfg.testNow
	if now == nil {
		now = time.Now
	}

	c := &Client{
		baseRoot:            base,
		syncURL:             base + syncPath,
		streamURL:           base + streamPath,
		tokenExchangeURL:    base + tokenExchangePath,
		host:                u.Host,
		apiKey:              cfg.APIKey,
		keyType:             keyType,
		ttl:                 ttl,
		httpClient:          httpClient,
		streamClient:        streamClient,
		ownsClients:         ownsClients,
		log:                 component(baseLogger, logComponentClient),
		streamLog:           component(baseLogger, logComponentStream),
		wifLog:              component(baseLogger, logComponentWIF),
		observer:            observer,
		pollingSchedule:     schedule,
		streamIdleTimeout:   idleTimeout,
		wif:                 wif,
		exchangeTarget:      target,
		holdInterval:        holdInterval,
		startupOutput:       cfg.testStartupOutput,
		now:                 now,
		syncSlot:            make(chan struct{}, 1),
		disableSyncErrorLog: cfg.DisableSyncErrorLog,
	}

	// Background work runs on a client-lifetime context, deliberately decoupled
	// from ctx: ctx may be request-scoped or carry a deadline, and neither should
	// end a refresh or the SSE stream. Close cancels it. Built before the stream
	// goroutine starts so the stream can be parented on it.
	//
	//nolint:contextcheck // not deriving from ctx is the point; see the doc comment
	c.bgCtx, c.bgCancel = context.WithCancel(context.Background())

	// When WIF is in use, exchange a session JWT before the initial sync.
	if c.wif != nil {
		if err := c.refreshSession(ctx, false); err != nil {
			// Close, not only a cancel: it waits for the renewal goroutine.
			_ = c.Close()
			return nil, fmt.Errorf("%w: %w", ErrSyncFailed, err)
		}
	}

	// Blocking initial sync - failure prevents the client from being used.
	if err := c.Sync(ctx); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("%w: %w", ErrSyncFailed, err)
	}

	c.log.Info("client ready",
		"key_type", c.keyType, "kind", c.Kind(), "ttl", ttl,
		"wif", providerLabel(c.wif), "stream_idle_timeout", idleTimeout)
	c.reportStartup(cfg.Logger == nil)

	streamCtx, streamCancel := context.WithCancel(c.bgCtx)
	c.streamCancel = streamCancel
	c.goBackground("stream", func(context.Context) { c.runStream(streamCtx) })
	return c, nil
}

// refuseRedirect is the redirect policy for every request the SDK makes.
//
// The API key travels in X-Nexus-API-Key, and net/http drops only its own list of
// sensitive headers (Authorization, WWW-Authenticate, Cookie, Cookie2) when a
// redirect changes domain - every other header, a custom one included, is copied
// unconditionally. Following a redirect would therefore hand the key to whatever
// host the response named, and would then let that host's payload become the
// cache. The Nexus API does not redirect, so refusing costs nothing and the error
// names the location for whoever misconfigured the endpoint.
func refuseRedirect(req *http.Request, via []*http.Request) error {
	return fmt.Errorf("nexus: refusing to follow a redirect to %q (from %q): a Nexus endpoint does not redirect, and following one would send the API key to another host",
		req.URL.Redacted(), via[len(via)-1].URL.Redacted())
}

// recoverWorker absorbs a panic on one of the SDK's own background goroutines and
// reports it with a stack trace.
//
// A panic can only be recovered on the goroutine that raised it, and these
// goroutines are started by the SDK rather than by the caller - so without this
// an SDK-side bug would terminate the host application, which has no way to
// intervene. The affected worker stops; the rest of the client keeps serving.
func (c *Client) recoverWorker(worker string) {
	if r := recover(); r != nil {
		c.log.Error("internal worker panicked and was stopped",
			"worker", worker, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
	}
}

// Sync fetches the latest state from GET /v1/sync and atomically replaces
// the local cache.
//
// ETag / If-None-Match is used automatically. A 304 Not Modified response
// resets the TTL without downloading data. Sync is safe to call concurrently:
// calls run one at a time, so the cache always holds the newest response.
func (c *Client) Sync(ctx context.Context) error {
	if c.closed.Load() {
		return ErrClosed
	}
	if err := c.holds.refusesExplicit(opSync, c.clock()); err != nil {
		return err
	}
	if c.syncSlot != nil {
		select {
		case c.syncSlot <- struct{}{}:
			defer func() { <-c.syncSlot }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	err := c.syncOnce(ctx)
	if errors.Is(err, errRetryWithRenewedSession) {
		err = c.syncOnce(ctx)
	}
	return err
}

// errRetryWithRenewedSession is syncOnce asking Sync for one more attempt: the
// backend rejected the session the request carried, which has been dropped so
// the retry renews it.
var errRetryWithRenewedSession = errors.New("nexus: the session was rejected; retrying on a renewed one")

// syncOnce runs one GET /v1/sync. The caller holds the sync slot.
func (c *Client) syncOnce(ctx context.Context) error {
	req, err := c.newRequest(ctx, http.MethodGet, c.syncURL, nil)
	if err != nil {
		return fmt.Errorf("nexus: building sync request: %w", err)
	}

	if err := c.applyAuth(ctx, req); err != nil {
		return err
	}

	// Conditional sync: skip download if server state is unchanged.
	c.mu.RLock()
	etag := c.etag
	c.mu.RUnlock()
	if etag != "" {
		req.Header.Set(headerIfNoMatch, etag)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("nexus: sync request: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		// Cache is still current; reset the TTL clock, and put back any file a
		// temp cleaner removed since the last sync.
		drain(resp)
		c.mu.RLock()
		secrets, previous := c.snapshot.secrets, c.snapshot.filePaths
		c.mu.RUnlock()
		paths, superseded, err := c.materialise(secrets, previous)
		if err != nil {
			return err
		}
		c.mu.Lock()
		c.syncedAt = c.clock()
		c.snapshot.filePaths = paths
		c.mu.Unlock()
		c.removeSuperseded(superseded)
		c.syncSucceeded()
		c.log.Debug("sync not modified - cache retained")
		return nil
	case http.StatusOK:
		// Decode and replace the cache below.
	default:
		err := c.classifyResponse(opSync, resp, c.clock())
		if errors.Is(err, ErrUnauthorized) && c.rejectedSession(req) {
			c.holds.forget(HaltUnauthorized)
			c.wifLog.Warn("the backend rejected the session - renewing it and retrying once")
			return errRetryWithRenewedSession
		}
		return err
	}

	var sr syncResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&sr); err != nil {
		return fmt.Errorf("nexus: decoding sync response: %w", err)
	}

	snap := syncSnapshot{
		keyType: sr.KeyType,
		configs: nilToEmpty(sr.Configs),
		secrets: nilToEmpty(sr.Secrets),
		flags:   nilToEmpty(sr.Flags),
		errors:  sr.Errors,
	}

	newETag := resp.Header.Get(headerETag)

	c.mu.RLock()
	previousPaths := c.snapshot.filePaths
	c.mu.RUnlock()
	paths, superseded, err := c.materialise(snap.secrets, previousPaths)
	if err != nil {
		return err
	}
	snap.filePaths = paths

	c.mu.Lock()
	previousErrors := c.snapshot.errors
	c.snapshot = snap
	c.etag = newETag
	c.syncedAt = c.clock()
	if sr.ServiceKind != "" {
		c.kind = sr.ServiceKind
	}
	c.mu.Unlock()

	if !c.disableSyncErrorLog {
		c.logNewSyncErrors(previousErrors, snap.errors)
	}

	// After the snapshot is published, so a subscriber that reads the cache sees
	// what the notification is about.
	c.notifySubscribers()

	c.removeSuperseded(superseded)

	c.syncSucceeded()
	c.log.Debug("sync complete",
		"configs", len(snap.configs), "secrets", len(snap.secrets), "flags", len(snap.flags),
		"key_type", sr.KeyType, "kind", sr.ServiceKind)
	return nil
}

// logNewSyncErrors logs each omission in next that previous did not already report.
func (c *Client) logNewSyncErrors(previous, next []SyncError) {
	for _, e := range next {
		if slices.Contains(previous, e) {
			continue
		}
		c.log.Warn("sync left out a resource",
			"resource_type", e.ResourceType, "key", e.Key, "code", e.Code, "secret", e.Secret, "detail", e.Detail)
	}
}

// SyncErrors returns the resources the server left out of the last sync that
// carried data - a secret with no value, a config whose secret reference did not
// resolve. Nil when everything was delivered; a 304 keeps the previous list.
func (c *Client) SyncErrors() []SyncError {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Clone(c.snapshot.errors)
}

// drain reads and discards a bounded amount of a response body so the underlying
// connection can be reused. net/http will not reuse a connection whose body was
// left unread, so an early return without this quietly throws the connection away.
func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, errorBodyBytes))
}

// syncSucceeded clears the background-refresh failure backoff.
func (c *Client) syncSucceeded() {
	c.holds.clearOnSuccess()
	c.syncMu.Lock()
	c.syncFailures = 0
	c.nextSyncNotBefore = time.Time{}
	c.syncMu.Unlock()
}

// syncFailed advances the background-refresh failure backoff and returns the
// delay it applied.
func (c *Client) syncFailed() time.Duration {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	c.syncFailures++
	delay := min(syncBackoffInitial<<min(c.syncFailures-1, 6), syncBackoffMax)
	c.nextSyncNotBefore = c.clock().Add(delay)
	return delay
}

// GetConfig returns the resolved value for the given config key.
//
// The boolean return is false when the key does not exist in the cache.
//
// JSON types map as follows:
//
//	string  → string
//	number  → json.Number
//	boolean → bool
//	object  → map[string]any
//	array   → []any
//	null    → nil
//
// Numbers are json.Number, not float64. float64 cannot hold an integer above
// 2^53 exactly, so an id or an amount in minor units would come back altered with
// nothing to indicate it; json.Number carries the exact text off the wire and
// converts on request, returning an error rather than a wrong value:
//
//	n, ok := client.GetConfig("max_items")
//	limit, err := n.(json.Number).Int64()
//
// GetConfigAs is usually easier - it decodes straight into your own type.
//
// All __NEXUS_REF__ placeholders are resolved server-side; the SDK always
// receives final values.
func (c *Client) GetConfig(key string) (any, bool) {
	c.ensureFresh()

	c.mu.RLock()
	entry, ok := c.snapshot.configs[key]
	c.mu.RUnlock()

	if !ok {
		return nil, false
	}
	// Deep-copy so a caller mutating a returned object/array cannot reach into
	// the shared cache and race a concurrent Sync. Scalars are returned as-is.
	return deepCopyValue(entry.Value), true
}

// GetSecret returns the plaintext value of a secret by key.
//
// Returns ErrPublicKeyRestricted when the client was initialised with a wxp_
// key - secrets are never included in public-key sync responses.
// Returns ErrServiceKindMismatch when the service's kind is "frontend" -
// frontend services are public by design and must not hold secrets.
// Returns ErrSecretNotFound when the key does not exist in the cache.
func (c *Client) GetSecret(key string) (string, error) {
	if err := c.secretGuard(); err != nil {
		return "", err
	}

	c.ensureFresh()

	c.mu.RLock()
	entry, ok := c.snapshot.secrets[key]
	c.mu.RUnlock()

	if !ok {
		return "", ErrSecretNotFound
	}
	return entry.Value, nil
}

// FindFlag returns the is_active state of the named feature flag and whether the
// flag is present in the cache at all.
//
// GetFlag collapses "absent" and "present and off" into one boolean, so a caller
// that has to tell them apart - an OpenFeature provider reporting FLAG_NOT_FOUND,
// or code deciding whether to consult a targeted evaluation - cannot use it.
// FindFlag never makes a network call; it reads from the in-memory cache only.
func (c *Client) FindFlag(key string) (value bool, ok bool) {
	c.ensureFresh()

	c.mu.RLock()
	entry, found := c.snapshot.flags[key]
	c.mu.RUnlock()

	if !found {
		return false, false
	}
	return entry.IsActive, true
}

// GetFlag returns the is_active state of the named feature flag.
//
// If the key does not exist in the cache, defaultValue is returned.
// GetFlag never makes a network call - it reads from the in-memory cache only.
func (c *Client) GetFlag(key string, defaultValue bool) bool {
	if value, ok := c.FindFlag(key); ok {
		return value
	}
	return defaultValue
}

// GetAllConfigs returns a snapshot of every config key → resolved value
// currently held in the in-memory cache. Values follow the same type mapping as
// GetConfig, including json.Number for numbers.
//
// Every value is deep-copied, so the returned map is safe to read and to mutate
// without reaching into the cache.
// The cache is refreshed in the background when the TTL has elapsed
// (same behaviour as GetConfig).
func (c *Client) GetAllConfigs() map[string]any {
	c.ensureFresh()
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make(map[string]any, len(c.snapshot.configs))
	for k, e := range c.snapshot.configs {
		// Deep-copy each value: object/array configs are reference types, and
		// returning the cached reference would let a caller mutate the shared
		// snapshot (and race a concurrent Sync). Scalars are copied by value.
		out[k] = deepCopyValue(e.Value)
	}
	return out
}

// deepCopyValue returns a deep copy of a JSON-decoded value so callers cannot
// mutate the shared cache through a returned reference. encoding/json only
// produces two mutable kinds - map[string]any (objects) and []any (arrays) -
// which are cloned recursively; every other kind (string, float64, bool, nil,
// json.Number) is immutable or copied by value and returned as-is.
func deepCopyValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = deepCopyValue(e)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = deepCopyValue(e)
		}
		return out
	default:
		return v
	}
}

// GetConfigAs decodes the config value for key into T.
//
// It is a function rather than a method because Go methods cannot have type
// parameters. Decoding happens from the exact bytes the backend sent, so numeric
// precision and field-level JSON tags behave exactly as they would if you had
// unmarshalled the response yourself:
//
//	type Endpoint struct {
//	    Host string `json:"host"`
//	    Port int    `json:"port"`
//	}
//
//	endpoint, err := nexus.GetConfigAs[Endpoint](client, "db.endpoint")
//
// Returns ErrConfigNotFound when the key is absent from the cache, and a wrapped
// decode error when the stored value does not fit T. The cache is refreshed in the
// background when the TTL has elapsed, exactly as for GetConfig.
func GetConfigAs[T any](c *Client, key string) (T, error) {
	var out T

	c.ensureFresh()

	c.mu.RLock()
	entry, ok := c.snapshot.configs[key]
	c.mu.RUnlock()

	if !ok {
		return out, fmt.Errorf("%w: %q", ErrConfigNotFound, key)
	}
	if len(entry.Raw) == 0 {
		return out, fmt.Errorf("nexus: config %q holds no value", key)
	}
	dec := json.NewDecoder(bytes.NewReader(entry.Raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return out, fmt.Errorf("nexus: decoding config %q into %T: %w", key, out, err)
	}
	return out, nil
}

// GetAllFlags returns a snapshot of every feature flag key → is_active state
// currently held in the in-memory cache.
//
// The returned map is a shallow copy - safe to read, must not be mutated.
// The cache is refreshed in the background when the TTL has elapsed
// (same behaviour as GetFlag).
func (c *Client) GetAllFlags() map[string]bool {
	c.ensureFresh()
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make(map[string]bool, len(c.snapshot.flags))
	for k, e := range c.snapshot.flags {
		out[k] = e.IsActive
	}
	return out
}

// KeyType returns the key type the backend reported on the last sync: "sk" for a
// secret key, "pk" for a public key or for a WIF session on a frontend service, and
// "wif" for a WIF session on a backend service.
//
// A public verdict from either signal - the key's wxp_ prefix, or the backend - is
// final, because the only thing the answer gates is a refusal.
func (c *Client) KeyType() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.effectiveKeyTypeLocked()
}

// effectiveKeyTypeLocked reports the key type with c.mu held for reading.
func (c *Client) effectiveKeyTypeLocked() string {
	switch {
	case c.keyType == keyTypePK || c.snapshot.keyType == keyTypePK:
		return keyTypePK
	case c.snapshot.keyType != "":
		return c.snapshot.keyType
	}
	return c.keyType
}

// secretGuard is the one check every secret operation runs - reads, file paths and
// writes alike: a public key, from either signal, and a frontend service both refuse.
func (c *Client) secretGuard() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.effectiveKeyTypeLocked() == keyTypePK {
		return ErrPublicKeyRestricted
	}
	if c.kind == ServiceKindFrontend {
		return ErrServiceKindMismatch
	}
	return nil
}

// Kind returns the service kind reported by the backend: "frontend",
// "backend", or "" if not yet determined. Available after the first
// successful sync (or token exchange when WIF is enabled).
func (c *Client) Kind() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.kind
}

// SyncedAt returns the timestamp of the last successful sync.
func (c *Client) SyncedAt() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.syncedAt
}

// SnapshotRevision reports how many times a sync has replaced the cache's
// contents.
//
// It is the cheapest way to tell a configuration change from everything else the
// client does: a 304, a stream reconnect, a fall-back to polling and a failed
// attempt all leave it unchanged. A wrapper that memoises anything derived from
// the cache - a per-user evaluation, a parsed config - reads it to learn that its
// own value is stale.
func (c *Client) SnapshotRevision() uint64 { return c.snapshotRevision.Load() }

// Subscribe registers fn to be called after a sync has replaced the cache's
// contents, and returns a function that cancels the registration.
//
// fn runs synchronously on the goroutine that applied the sync, so it must return
// promptly; send to a channel and do the work elsewhere if it cannot. A panic is
// contained and logged rather than allowed to reach the SDK's own goroutine. The
// callback fires after the new snapshot is visible, so a read inside it sees the
// new values - which is what distinguishes it from StreamObserver.OnEvent, which
// fires before the sync it announces.
//
// Cancelling is idempotent and safe to call from inside fn.
func (c *Client) Subscribe(fn func()) (cancel func()) {
	if fn == nil {
		return func() {
			// Nothing was registered, so there is nothing to cancel. Returning a
			// callable keeps `defer cancel()` valid at every call site.
		}
	}
	c.subMu.Lock()
	if c.closed.Load() {
		c.subMu.Unlock()
		return func() {
			// The client is closed: nothing was registered.
		}
	}
	if c.subscribers == nil {
		c.subscribers = make(map[uint64]func())
	}
	c.nextSubID++
	id := c.nextSubID
	c.subscribers[id] = fn
	c.subMu.Unlock()

	return func() {
		c.subMu.Lock()
		delete(c.subscribers, id)
		c.subMu.Unlock()
	}
}

// notifySubscribers bumps the revision and calls every subscriber.
//
// The snapshot is already published when this runs, so a callback that reads the
// cache sees the values the notification is about. Each call is guarded: these run
// on an SDK goroutine, where an unrecovered panic would end the host process.
func (c *Client) notifySubscribers() {
	c.snapshotRevision.Add(1)

	c.subMu.Lock()
	fns := make([]func(), 0, len(c.subscribers))
	for _, fn := range c.subscribers {
		fns = append(fns, fn)
	}
	c.subMu.Unlock()

	for _, fn := range fns {
		c.dispatchObserver("Subscribe", fn)
	}
}

// StreamConnected reports whether the SSE stream currently has a live connection.
//
// False means live updates are not arriving and the cache is being kept fresh by
// TTL polling alone - either because the stream has not connected yet, because it
// is between reconnect attempts, or because the client is closed. It is a
// point-in-time answer; use a StreamObserver to react to the transitions.
func (c *Client) StreamConnected() bool { return c.streamConnected.Load() }

// BillingOverdue reports whether the backend has answered 402 Payment Required -
// on any request - since the last successful sync. While true the SDK serves the
// last cached snapshot and holds the background refresh to one attempt every five
// minutes. It clears as soon as a sync succeeds (a 304 included).
func (c *Client) BillingOverdue() bool { return c.holds.billing() }

// ensureFresh triggers a single background Sync goroutine when the TTL has
// elapsed. It never blocks - stale data continues to be served during refresh.
//
// While billingOverdue is set the background loop throttles to billingRetryAt
// instead of the normal TTL, so the client recovers on its own once the
// tenant's invoices are settled.
func (c *Client) ensureFresh() {
	if c.closed.Load() {
		return
	}
	now := c.clock()
	if reason, _ := c.holds.active(now); reason != HaltNone {
		return
	}

	c.mu.RLock()
	expired := now.Sub(c.syncedAt) >= c.ttl
	c.mu.RUnlock()
	if !expired {
		return
	}

	c.syncMu.Lock()
	if c.isSyncing {
		c.syncMu.Unlock()
		return
	}
	// A failed sync leaves the cache expired, so every subsequent read would
	// arrive here and start another attempt as soon as the previous one finished.
	// This floor is what keeps a failing backend from taking a continuous request
	// stream for as long as the application keeps reading.
	if !c.nextSyncNotBefore.IsZero() && now.Before(c.nextSyncNotBefore) {
		c.syncMu.Unlock()
		return
	}
	c.isSyncing = true
	c.syncMu.Unlock()

	started := c.goBackground("background-sync", func(ctx context.Context) {
		defer func() {
			c.syncMu.Lock()
			c.isSyncing = false
			c.syncMu.Unlock()
		}()
		if err := c.Sync(ctx); err != nil {
			c.handleBackgroundSyncError(err)
		}
	})
	if !started {
		c.syncMu.Lock()
		c.isSyncing = false
		c.syncMu.Unlock()
	}
}

func (c *Client) handleBackgroundSyncError(err error) {
	// A refusal recorded its own hold, which already decides when to try again;
	// counting it as a failure too would stack a second backoff on top.
	if errIsHold(err) {
		c.log.Warn("background sync held by the backend - serving the cached snapshot",
			"error", err, "halt_reason", c.HaltReason())
		return
	}
	delay := c.syncFailed()
	c.log.Error("background sync failed - serving the cached snapshot",
		"error", err, "retry_in", delay)
}

// backgroundContext returns the client-lifetime context used for background
// work (TTL refresh, pre-emptive session refresh). It falls back to
// context.Background() for the degenerate case of a Client not built via
// NewClient, where bgCtx was never assigned.
func (c *Client) backgroundContext() context.Context {
	if c.bgCtx != nil {
		return c.bgCtx
	}
	return context.Background()
}

// detectKeyType returns keyTypePK for wxp_ prefixed keys, keyTypeSK otherwise.
// Legacy keys without a prefix are treated as sk-level.
func detectKeyType(apiKey string) string {
	if strings.HasPrefix(apiKey, "wxp_") {
		return keyTypePK
	}
	return keyTypeSK
}

// providerLabel returns a printable label for a client's WIF source: "off" when
// WIF is not in use, and "custom" for an override whose caller did not name a
// provider.
func providerLabel(src *wifSource) string {
	switch {
	case src == nil:
		return "off"
	case src.provider == "":
		return "custom"
	default:
		return src.provider.String()
	}
}

// nilToEmpty is a set of generic helpers that replace nil maps with empty ones
// so callers can read from them without nil-map panics.

func nilToEmpty[K comparable, V any](m map[K]V) map[K]V {
	if m == nil {
		return make(map[K]V)
	}
	return m
}

// SetSecret creates or updates a secret on the Nexus backend.
//
// The secret is stored as a plain-text value under the given key. Returns
// ErrPublicKeyRestricted when the client was initialised with a wxp_ key -
// write operations are not permitted via public keys. A key that is empty, "." or
// "..", or carries a control character, is refused without a request.
func (c *Client) SetSecret(ctx context.Context, key, value string) error {
	const op = "SetSecret"
	if err := validateSecretKey(op, key); err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"key": key, "value": value, "type": "text"})
	if err != nil {
		return fmt.Errorf("nexus: %s: marshal: %w", op, err)
	}
	return c.write(ctx, op, http.MethodPost, c.baseRoot+"/v1/secrets", body)
}

// DeleteSecret removes the secret with the given key from the Nexus backend.
//
// Returns ErrPublicKeyRestricted when the client was initialised with a wxp_
// key. Returns ErrNotFound when the key does not exist on the backend.
func (c *Client) DeleteSecret(ctx context.Context, key string) error {
	const op = "DeleteSecret"
	if err := validateSecretKey(op, key); err != nil {
		return err
	}
	return c.write(ctx, op, http.MethodDelete, c.baseRoot+"/v1/secrets/"+url.PathEscape(key), nil)
}

// DeleteSecretVersion removes a specific version of a secret from the Nexus backend.
//
// Returns ErrPublicKeyRestricted when the client was initialised with a wxp_
// key. Returns ErrNotFound when the key or version does not exist on the backend.
// version must be positive.
func (c *Client) DeleteSecretVersion(ctx context.Context, key string, version int) error {
	const op = "DeleteSecretVersion"
	if err := validateSecretKey(op, key); err != nil {
		return err
	}
	if version <= 0 {
		return fmt.Errorf("nexus: %s: version must be positive, got %d", op, version)
	}
	u := c.baseRoot + "/v1/secrets/" + url.PathEscape(key) + "?" + url.Values{"version": {strconv.Itoa(version)}}.Encode()
	return c.write(ctx, op, http.MethodDelete, u, nil)
}

// validateSecretKey refuses a key that cannot name a secret: empty, a dot segment
// ("." and ".." survive url.PathEscape and would make the path resolve to a
// different endpoint), or one carrying a control character.
func validateSecretKey(op, key string) error {
	if key == "" || key == "." || key == ".." {
		return fmt.Errorf("nexus: %s: invalid secret key %q", op, key)
	}
	for i := 0; i < len(key); i++ {
		if b := key[i]; b < 0x20 || b == 0x7f {
			return fmt.Errorf("nexus: %s: the secret key contains a control character", op)
		}
	}
	return nil
}

// write sends one secret write: the public-key guard, the explicit-call holds,
// then the request, with every non-2xx answer classified once.
func (c *Client) write(ctx context.Context, op, method, url string, body []byte) error {
	if c.closed.Load() {
		return ErrClosed
	}
	if err := c.secretGuard(); err != nil {
		return err
	}
	if err := c.holds.refusesExplicit(op, c.clock()); err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := c.newRequest(ctx, method, url, reader)
	if err != nil {
		return fmt.Errorf("nexus: %s: build request: %w", op, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := c.applyAuth(ctx, req); err != nil {
		return fmt.Errorf("nexus: %s: auth: %w", op, err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("nexus: %s: request: %w", op, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		drain(resp)
		return nil
	}
	return c.classifyResponse(op, resp, c.clock())
}
