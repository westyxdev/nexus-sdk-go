package openfeature

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	of "github.com/open-feature/go-sdk/openfeature"
	nexus "github.com/westyxdev/nexus-sdk-go"
)

// flagNotFound builds the FLAG_NOT_FOUND detail message for a key that is absent from
// the cache. One helper rather than the same literal at each evaluation method keeps the
// wording consistent across them.
func flagNotFound(flag string) of.ResolutionError {
	return of.NewFlagNotFoundResolutionError(flag + " not found")
}

// nexusClientIface is the subset of *nexus.Client used by NexusProvider.
// It is defined here so tests can substitute a lightweight fake without
// starting a real HTTP server.
type nexusClientIface interface {
	FindFlag(key string) (bool, bool)
	GetConfig(key string) (any, bool)
	GetAllFlags() map[string]bool
	EvaluateAB(ctx context.Context, keys []string, userID string, attributes map[string]string) (map[string]bool, error)
	Subscribe(fn func()) (cancel func())
	HaltReason() nexus.HaltReason
}

// The provider implements the OpenFeature lifecycle, so the OpenFeature API's own
// Shutdown and a SetProvider that replaces it release the provider.
var (
	_ of.FeatureProvider          = (*NexusProvider)(nil)
	_ of.StateHandler             = (*NexusProvider)(nil)
	_ of.ContextAwareStateHandler = (*NexusProvider)(nil)
	_ of.EventHandler             = (*NexusProvider)(nil)
)

// staleReason is the OpenFeature STALE reason: the resolved value is real but not
// authoritative for this evaluation.
//
// It is a literal rather than a constant from the Go SDK, which defines only
// eight reasons and STALE is not among them - StaleState there is a provider
// lifecycle state, not a resolution reason. The specification permits a reason
// outside its enumerated set, so the string is the correct way to express it.
const staleReason = of.Reason("STALE")

// NexusProvider implements the OpenFeature FeatureProvider interface.
// It wraps an initialized *nexus.Client. The client must already be initialized
// (NewClient returned without error) before passing it here.
//
// Boolean evaluation is per-user when the EvaluationContext carries a targeting
// key: the provider evaluates the flag through the Nexus AB Testing endpoint,
// which applies the flag's rollout percentage and cohort rules to that identity.
// Without a targeting key it reads the synced snapshot, as it always has. The
// other resolutions map to config values and are never targeted - a config value
// has no per-user dimension in Nexus.
type NexusProvider struct {
	client nexusClientIface
	memo   *targetingMemo
	log    *slog.Logger

	// events carries PROVIDER_CONFIGURATION_CHANGED to the OpenFeature SDK. It is
	// buffered and written without blocking: the send happens on the client's sync
	// goroutine, and a provider that was never registered has no reader at all.
	events chan of.Event

	// unsubscribe releases the client-side registration. Shutdown calls it.
	unsubscribe  func()
	shutdownOnce sync.Once
	shutdownErr  error

	// mu guards lastFlags, which is what makes FlagChanges nameable, and closed,
	// which stops a snapshot callback already running from sending on events
	// after Shutdown has closed it.
	mu        sync.Mutex
	lastFlags map[string]bool
	closed    bool
}

// eventBuffer is how many change events are held for a consumer that is slow or
// absent. One is enough to coalesce: the event carries no state a later one lacks,
// and the value a handler reads afterwards comes from the client, not the event.
const eventBuffer = 1

// Option configures a NexusProvider.
type Option func(*providerConfig)

type providerConfig struct {
	ttl     time.Duration
	maxKeys int
	log     *slog.Logger
}

// WithTargetingTTL sets how long a targeted evaluation is reused for the same
// user and flag before the provider asks again. The default is 30 seconds.
//
// A longer TTL costs fewer requests and delays how quickly a cohort or rollout
// change becomes visible; a shorter one does the opposite. Zero and negative
// values are rejected by New rather than treated as "no caching", because a zero
// would turn every evaluation into a network call - which is the regression the
// memo exists to prevent, arrived at by configuration instead of by code.
func WithTargetingTTL(ttl time.Duration) Option {
	return func(c *providerConfig) { c.ttl = ttl }
}

// WithMaxTargetingKeys bounds how many evaluation contexts' targeted results are
// held at once - a context being a targeting key together with its attributes. The
// default is 10 000. Reaching the bound evicts the least recently used entry.
func WithMaxTargetingKeys(n int) Option {
	return func(c *providerConfig) { c.maxKeys = n }
}

// WithLogger sets the logger the provider reports through. The default discards
// everything, because a library that writes to the process's default logger
// without being asked is a library that decides where the application's output
// goes.
//
// The provider cannot borrow the client's logger: it is unexported, and the
// OpenFeature Go SDK does not pass a logger to a provider's evaluation methods.
func WithLogger(log *slog.Logger) Option {
	return func(c *providerConfig) { c.log = log }
}

// New returns a NexusProvider backed by the given Nexus client, panicking on an
// invalid option or a nil client.
//
// Prefer NewProvider, which reports the same conditions as an error. This is the
// Must-style form, kept for the call sites written against it: a provider is
// built once at start-up, so panicking there is defensible, but it is the caller's
// choice to make rather than the library's.
func New(client *nexus.Client, opts ...Option) *NexusProvider {
	p, err := NewProvider(client, opts...)
	if err != nil {
		panic(err.Error())
	}
	return p
}

// NewProvider returns a NexusProvider backed by the given Nexus client, reporting
// an invalid option rather than panicking.
//
// This is the constructor to prefer. New is its Must-style wrapper - the
// regexp.Compile / regexp.MustCompile pairing - kept because it is the published
// signature; a library that ends the host process over a caller's configuration
// mistake is the wrong trade when an error can be returned instead.
//
// The provider registers a change subscription on the client, so a configuration
// change invalidates its targeted results and is announced to the OpenFeature SDK
// as PROVIDER_CONFIGURATION_CHANGED. Close releases that registration; closing the
// client releases it too.
func NewProvider(client *nexus.Client, opts ...Option) (*NexusProvider, error) {
	if client == nil {
		return nil, errors.New("nexus/openfeature: client must not be nil")
	}
	cfg := providerConfig{
		ttl:     defaultTargetingTTL,
		maxKeys: defaultMaxTargetingKeys,
		log:     slog.New(slog.DiscardHandler),
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.ttl <= 0 {
		return nil, fmt.Errorf("nexus/openfeature: WithTargetingTTL must be positive, got %v", cfg.ttl)
	}
	if cfg.maxKeys <= 0 {
		return nil, fmt.Errorf("nexus/openfeature: WithMaxTargetingKeys must be positive, got %d", cfg.maxKeys)
	}
	if cfg.log == nil {
		return nil, errors.New("nexus/openfeature: WithLogger was given a nil logger")
	}

	return newProvider(client, cfg), nil
}

// newProvider builds the provider and starts watching the client. Separate from
// NewProvider so the package's own tests can supply a client fake.
func newProvider(client nexusClientIface, cfg providerConfig) *NexusProvider {
	p := &NexusProvider{
		client:    client,
		memo:      newTargetingMemo(cfg.ttl, cfg.maxKeys),
		log:       cfg.log,
		events:    make(chan of.Event, eventBuffer),
		lastFlags: client.GetAllFlags(),
	}
	p.unsubscribe = client.Subscribe(p.onSnapshotChange)
	return p
}

// EventChannel implements the OpenFeature EventHandler interface, which is how a
// provider reports that the flag management system changed underneath it.
func (p *NexusProvider) EventChannel() <-chan of.Event { return p.events }

// Init implements of.StateHandler. The client is already synced when the provider
// is built, so there is nothing to wait for.
func (p *NexusProvider) Init(of.EvaluationContext) error { return nil }

// InitWithContext implements of.ContextAwareStateHandler.
func (p *NexusProvider) InitWithContext(context.Context, of.EvaluationContext) error { return nil }

// Shutdown implements of.StateHandler: the OpenFeature API calls it from its own
// Shutdown and when a SetProvider replaces this provider. It releases the client
// subscription, ends the targeted fetches in flight and closes the event channel.
// Calling it more than once is a no-op.
func (p *NexusProvider) Shutdown() { _ = p.ShutdownWithContext(context.Background()) }

// ShutdownWithContext implements of.ContextAwareStateHandler; ctx bounds the wait
// for fetches in flight.
func (p *NexusProvider) ShutdownWithContext(ctx context.Context) error {
	p.shutdownOnce.Do(func() {
		if p.unsubscribe != nil {
			p.unsubscribe()
		}
		p.shutdownErr = p.memo.shutdown(ctx)
		p.mu.Lock()
		p.closed = true
		close(p.events)
		p.mu.Unlock()
	})
	return p.shutdownErr
}

// Close is Shutdown, kept for callers that manage the provider themselves.
//
// Optional: closing the Nexus client drops every subscription it holds, so a
// provider that lives as long as its client needs no explicit shutdown.
func (p *NexusProvider) Close() { p.Shutdown() }

// onSnapshotChange runs after the client has replaced its cache.
//
// Two things follow from a changed snapshot. The memo holds per-user answers the
// AB endpoint gave for the previous configuration - a rollout percentage or a
// cohort rule may have moved without any snapshot value changing - so all of it is
// dropped rather than reasoned about. And the flags whose static value moved are
// nameable, which is what ProviderEventDetails.FlagChanges is for.
//
// It runs on the client's sync goroutine, so it does no I/O and never blocks.
func (p *NexusProvider) onSnapshotChange() {
	current := p.client.GetAllFlags()

	p.memo.invalidateAll()

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	changed := changedFlags(p.lastFlags, current)
	p.lastFlags = current
	if len(changed) == 0 {
		return
	}
	event := of.Event{
		ProviderName: "Nexus",
		EventType:    of.ProviderConfigChange,
		ProviderEventDetails: of.ProviderEventDetails{
			Message:     "nexus: the service configuration changed",
			FlagChanges: changed,
		},
	}
	select {
	case p.events <- event:
	default:
		// The buffer already holds an unread change. Dropping this one loses
		// nothing: a handler re-reads the client, not the event.
		p.log.Debug("nexus/openfeature: dropped a configuration-change event, the previous one is unread",
			"flag_changes", len(changed))
	}
}

// changedFlags returns the keys whose value differs between two snapshots,
// including those added and removed, sorted so the event is deterministic.
func changedFlags(before, after map[string]bool) []string {
	var changed []string
	for k, v := range after {
		if old, ok := before[k]; !ok || old != v {
			changed = append(changed, k)
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			changed = append(changed, k)
		}
	}
	slices.Sort(changed)
	return changed
}

func (p *NexusProvider) Metadata() of.Metadata {
	return of.Metadata{Name: "Nexus"}
}

func (p *NexusProvider) Hooks() []of.Hook { return nil }

// BooleanEvaluation resolves a feature flag, per-user when the evaluation
// context carries a targeting key.
//
// The order matters and each step exists for a reason:
//
//  1. A flag absent from the snapshot is FLAG_NOT_FOUND, decided locally. This is
//     also what keeps an unknown key away from the AB endpoint, which answers
//     false for a flag the project does not have - indistinguishable from
//     "exists and off", and it would override the caller's default while
//     claiming a successful targeted evaluation.
//  2. No targeting key means nothing to target on: the snapshot value, STATIC.
//     An application that passes no identity is unaffected by any of this.
//  3. A live memo entry is CACHED, which is what the reason exists for.
//  4. Otherwise one request evaluates every known flag for this user, and the
//     answer is TARGETING_MATCH.
//
// SPLIT is never reported. The endpoint returns booleans only, so a rollout
// bucket and a cohort match are indistinguishable here; TARGETING_MATCH covers
// both, being defined as the result of a dynamic evaluation such as a rule or
// user-targeting.
func (p *NexusProvider) BooleanEvaluation(
	ctx context.Context, flag string, defaultValue bool, evalCtx of.FlattenedContext,
) of.BoolResolutionDetail {
	snapshotValue, known := p.client.FindFlag(flag)
	if !known {
		return of.BoolResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: of.ProviderResolutionDetail{
				Reason:          of.DefaultReason,
				ResolutionError: flagNotFound(flag),
			},
		}
	}

	targetingKey, attributes := p.targetingFrom(evalCtx)
	if targetingKey == "" {
		return boolDetail(snapshotValue, of.StaticReason)
	}
	key := memoKey(targetingKey, attributes)

	if value, present := p.memo.lookup(key, flag); present {
		return boolDetail(value, of.CachedReason)
	}
	if p.memo.addonSuppressed() {
		// A recent answer said the add-on is not active. For such a project the
		// snapshot is the authoritative value, not a stale one.
		return boolDetail(snapshotValue, of.StaticReason)
	}
	if reason := p.client.HaltReason(); reason != nexus.HaltNone {
		// The client holds every path while the backend says so - a quarantine, a
		// lockdown, an environment switched off and the rest - and this is one of
		// them: no request, the snapshot value, not authoritative.
		return boolDetail(snapshotValue, staleReason)
	}

	keys := flagKeys(p.client.GetAllFlags())
	values, err := p.memo.fetchOnce(ctx, key, keys, targetingKey, attributes, p.client.EvaluateAB)
	switch {
	case err == nil:
		p.memo.clearAddonSuppression()
		if value, present := values[flag]; present {
			return boolDetail(value, of.TargetingMatchReason)
		}
		// The flag was in the snapshot a moment ago and is not in the response.
		// The snapshot value is the honest answer and it is not authoritative for
		// this user, which is exactly what STALE means.
		return boolDetail(snapshotValue, staleReason)

	case isAddonMissing(err):
		p.memo.suppressAddon()
		p.log.Debug("nexus/openfeature: AB Testing add-on is not active; serving the synced snapshot",
			"flag", flag, "suppressed_for", addonSuppression)
		return boolDetail(snapshotValue, of.StaticReason)

	case isEnvironmentDisabled(err), isServiceLocked(err):
		// The client recorded the hold; until it ends HaltReason short-circuits above.
		p.log.Warn("nexus/openfeature: the backend is holding this service; targeted evaluations serve the synced snapshot",
			"flag", flag, "error", err)
		return boolDetail(snapshotValue, staleReason)

	default:
		// Deliberately not an error resolution. The OpenFeature specification
		// requires that evaluation not throw and that an abnormal execution
		// returns the *default* value - so reporting an error here would hand
		// back false for a flag that is genuinely on, because of one failed
		// request. The snapshot value with STALE is honest and strictly better.
		p.log.Debug("nexus/openfeature: targeted evaluation failed; serving the synced snapshot",
			"flag", flag, "error", err)
		return boolDetail(snapshotValue, staleReason)
	}
}

// boolDetail builds a successful boolean resolution. Per the specification the
// error-message field must not be populated in normal execution, so nothing here
// sets one - including the STALE path, which is a success.
func boolDetail(value bool, reason of.Reason) of.BoolResolutionDetail {
	return of.BoolResolutionDetail{
		Value: value,
		ProviderResolutionDetail: of.ProviderResolutionDetail{
			Reason:  reason,
			Variant: strconv.FormatBool(value),
		},
	}
}

// flagKeys is the key set of the snapshot's flag map.
//
// Every known flag is evaluated in one request rather than only the one being
// asked for: an application typically reads several flags while handling a
// request, and one round trip for all of them is the difference between a
// per-user provider that is affordable and one that is not.
func flagKeys(flags map[string]bool) []string {
	keys := make([]string, 0, len(flags))
	for key := range flags {
		keys = append(keys, key)
	}
	return keys
}

// targetingFrom splits an evaluation context into the targeting key and the
// string attributes to evaluate cohort rules against.
//
// A non-string attribute is dropped and reported, not converted. Nexus compares
// cohort values as strings, and there is no conversion that is both obvious and
// lossless - a large integer does not survive a float64, and a nested value has
// no textual form the service would match. Dropping it silently is how a cohort
// rule fails to match with nothing pointing at the cause, so it is logged with
// the field name and the type that was seen.
func (p *NexusProvider) targetingFrom(evalCtx of.FlattenedContext) (string, map[string]string) {
	targetingKey, _ := evalCtx[of.TargetingKey].(string)

	attributes := make(map[string]string, len(evalCtx))
	for name, raw := range evalCtx {
		if name == of.TargetingKey {
			continue
		}
		if value, ok := raw.(string); ok {
			attributes[name] = value
			continue
		}
		p.log.Debug("nexus/openfeature: dropping a non-string evaluation-context attribute; "+
			"Nexus cohort rules compare strings, so format the value at the call site",
			"attribute", name, "type", fmt.Sprintf("%T", raw))
	}
	return targetingKey, attributes
}

// StringEvaluation returns FLAG_NOT_FOUND when the config key is absent,
// TYPE_MISMATCH when the value is not a string.
func (p *NexusProvider) StringEvaluation(
	_ context.Context, flag string, defaultValue string, _ of.FlattenedContext,
) of.StringResolutionDetail {
	raw, ok := p.client.GetConfig(flag)
	if !ok {
		return of.StringResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: of.ProviderResolutionDetail{
				Reason:          of.DefaultReason,
				ResolutionError: flagNotFound(flag),
			},
		}
	}
	s, ok := raw.(string)
	if !ok {
		return of.StringResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: of.ProviderResolutionDetail{
				Reason:          of.ErrorReason,
				ResolutionError: of.NewTypeMismatchResolutionError(fmt.Sprintf("%s is not a string", flag)),
			},
		}
	}
	return of.StringResolutionDetail{
		Value: s,
		ProviderResolutionDetail: of.ProviderResolutionDetail{
			Reason:  of.StaticReason,
			Variant: s,
		},
	}
}

// FloatEvaluation resolves a numeric config value as a float64.
//
// Config numbers arrive as json.Number, the exact decimal text off the wire, so
// the conversion happens here rather than during decoding. float32 and float64 are
// also accepted for the benefit of hand-built test doubles. Anything else, or a
// number that will not parse as a float, returns TYPE_MISMATCH.
func (p *NexusProvider) FloatEvaluation(
	_ context.Context, flag string, defaultValue float64, _ of.FlattenedContext,
) of.FloatResolutionDetail {
	raw, ok := p.client.GetConfig(flag)
	if !ok {
		return of.FloatResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: of.ProviderResolutionDetail{
				Reason:          of.DefaultReason,
				ResolutionError: flagNotFound(flag),
			},
		}
	}

	floatMismatch := func(detail string) of.FloatResolutionDetail {
		return of.FloatResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: of.ProviderResolutionDetail{
				Reason:          of.ErrorReason,
				ResolutionError: of.NewTypeMismatchResolutionError(detail),
			},
		}
	}

	var value float64
	switch v := raw.(type) {
	case json.Number:
		parsed, err := v.Float64()
		if err != nil {
			return floatMismatch(fmt.Sprintf("%s = %s is not representable as a float: %v", flag, v, err))
		}
		if isIntegerLiteral(string(v)) {
			// A float64 holds every integer only up to 2^53: beyond it the conversion
			// silently picks a neighbour, which is a wrong value reported as STATIC.
			if i, err := v.Int64(); err != nil || i > maxExactFloatInt || i < -maxExactFloatInt {
				return floatMismatch(fmt.Sprintf("%s = %s is an integer beyond 2^53, which a float64 cannot hold exactly - use IntEvaluation or ObjectEvaluation", flag, v))
			}
		}
		value = parsed
	case float64:
		value = v
	case float32:
		value = float64(v)
	default:
		return floatMismatch(fmt.Sprintf("%s is not a number", flag))
	}
	return of.FloatResolutionDetail{
		Value: value,
		ProviderResolutionDetail: of.ProviderResolutionDetail{
			Reason:  of.StaticReason,
			Variant: strconv.FormatFloat(value, 'g', -1, 64),
		},
	}
}

const (
	// maxExactFloatInt is 2^53, the largest magnitude below which a float64 holds
	// every integer exactly.
	maxExactFloatInt = 1 << 53
	// twoPow63 bounds int64: [-2^63, 2^63).
	twoPow63 = 1 << 63
)

// isIntegerLiteral reports whether a JSON number is written as an integer.
func isIntegerLiteral(s string) bool {
	return !strings.ContainsAny(s, ".eE")
}

// IntEvaluation resolves a numeric config value as an int64.
//
// A value that is not a whole number returns TYPE_MISMATCH rather than being
// truncated: 3.7 is not 3, and rounding it silently while reporting StaticReason
// would hand the caller a wrong number with nothing to indicate it. The same
// applies to a value outside int64's range - converting an out-of-range float to
// an integer is implementation-defined in Go, so it is rejected instead.
//
// Config numbers arrive as json.Number; int64 and float64 are also accepted for
// the benefit of hand-built test doubles.
func (p *NexusProvider) IntEvaluation(
	_ context.Context, flag string, defaultValue int64, _ of.FlattenedContext,
) of.IntResolutionDetail {
	raw, ok := p.client.GetConfig(flag)
	if !ok {
		return of.IntResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: of.ProviderResolutionDetail{
				Reason:          of.DefaultReason,
				ResolutionError: flagNotFound(flag),
			},
		}
	}

	intMismatch := func(detail string) of.IntResolutionDetail {
		return of.IntResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: of.ProviderResolutionDetail{
				Reason:          of.ErrorReason,
				ResolutionError: of.NewTypeMismatchResolutionError(detail),
			},
		}
	}

	var value int64
	switch v := raw.(type) {
	case json.Number:
		parsed, err := v.Int64()
		if err != nil {
			// Int64 rejects both a fractional value and one out of range, which is
			// exactly the distinction that matters here.
			return intMismatch(fmt.Sprintf("%s = %s is not an integer: %v", flag, v, err))
		}
		value = parsed
	case int64:
		value = v
	case float64:
		// The range check comes first: converting a float64 outside int64's range
		// is implementation-defined in Go (it saturates on arm64), so the
		// round-trip test alone would accept 2^63 there.
		if math.IsNaN(v) || v < -twoPow63 || v >= twoPow63 || v != math.Trunc(v) {
			return intMismatch(fmt.Sprintf("%s = %v is not a whole number in int64 range", flag, v))
		}
		value = int64(v)
	default:
		return intMismatch(fmt.Sprintf("%s is not an integer", flag))
	}
	return of.IntResolutionDetail{
		Value: value,
		ProviderResolutionDetail: of.ProviderResolutionDetail{
			Reason:  of.StaticReason,
			Variant: strconv.FormatInt(value, 10),
		},
	}
}

// ObjectEvaluation returns any config value as-is. FLAG_NOT_FOUND on miss;
// no type assertion is performed - the raw value (map, slice, string, …) is
// returned directly so callers can decode it themselves.
func (p *NexusProvider) ObjectEvaluation(
	_ context.Context, flag string, defaultValue interface{}, _ of.FlattenedContext,
) of.InterfaceResolutionDetail {
	raw, ok := p.client.GetConfig(flag)
	if !ok {
		return of.InterfaceResolutionDetail{
			Value: defaultValue,
			ProviderResolutionDetail: of.ProviderResolutionDetail{
				Reason:          of.DefaultReason,
				ResolutionError: flagNotFound(flag),
			},
		}
	}
	return of.InterfaceResolutionDetail{
		Value: raw,
		ProviderResolutionDetail: of.ProviderResolutionDetail{
			Reason: of.StaticReason,
		},
	}
}
