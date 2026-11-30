package openfeature

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	of "github.com/open-feature/go-sdk/openfeature"
	nexus "github.com/westyxdev/nexus-sdk-go"
)

// fakeClient is a test double for nexusClientIface.
// flags and configs are set directly on the struct before each test case.
type fakeClient struct {
	flags   map[string]bool
	configs map[string]any

	// abResults is what EvaluateAB returns; abErr takes precedence over it, and
	// abFunc, when set, over both. abPanicOnce makes the first call panic.
	abResults   map[string]bool
	abErr       error
	abFunc      func(userID string, attributes map[string]string) map[string]bool
	abPanicOnce bool

	// halt is what HaltReason reports.
	halt nexus.HaltReason

	// Recorded so a test can assert what actually reached the endpoint, and how
	// often - the batching and coalescing guarantees are about call counts.
	mu      sync.Mutex
	abCalls int
	abKeys  [][]string
	abUsers []string
	abAttrs []map[string]string
	abGate  chan struct{} // when non-nil, EvaluateAB blocks on it

	// subscribers holds what the provider registered, so a test can drive a
	// snapshot change the way a completed sync does.
	subscribers []func()
}

// Subscribe records the callback. The real client calls it after a sync has
// replaced the cache.
func (f *fakeClient) Subscribe(fn func()) func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subscribers = append(f.subscribers, fn)
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.subscribers = nil
	}
}

// notifySnapshotChange replaces the flags and fires the subscribers, which is what
// a completed sync does.
func (f *fakeClient) notifySnapshotChange(flags map[string]bool) {
	f.mu.Lock()
	f.flags = flags
	fns := append([]func(){}, f.subscribers...)
	f.mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

func (f *fakeClient) FindFlag(key string) (bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.flags[key]
	return v, ok
}

func (f *fakeClient) HaltReason() nexus.HaltReason {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.halt
}

func (f *fakeClient) setHalt(r nexus.HaltReason) {
	f.mu.Lock()
	f.halt = r
	f.mu.Unlock()
}

func (f *fakeClient) subscriberCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.subscribers)
}

func jsonNumber(s string) json.Number { return json.Number(s) }

func (f *fakeClient) GetConfig(key string) (any, bool) {
	v, ok := f.configs[key]
	return v, ok
}

func (f *fakeClient) GetAllFlags() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]bool, len(f.flags))
	for k, v := range f.flags {
		out[k] = v
	}
	return out
}

func (f *fakeClient) EvaluateAB(
	ctx context.Context, keys []string, userID string, attributes map[string]string,
) (map[string]bool, error) {
	f.mu.Lock()
	f.abCalls++
	f.abKeys = append(f.abKeys, slices.Clone(keys))
	f.abUsers = append(f.abUsers, userID)
	f.abAttrs = append(f.abAttrs, attributes)
	gate := f.abGate
	panicNow := f.abPanicOnce
	f.abPanicOnce = false
	fn := f.abFunc
	f.mu.Unlock()

	if gate != nil {
		// Like the real request, a blocked call ends with its context.
		select {
		case <-gate:
		case <-ctx.Done():
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if panicNow {
		panic("evaluate-ab blew up")
	}
	if fn != nil {
		return fn(userID, attributes), nil
	}
	if f.abErr != nil {
		// The real client records the hold such an answer implies; so does the fake.
		switch {
		case errors.Is(f.abErr, nexus.ErrEnvironmentDisabled):
			f.setHalt(nexus.HaltEnvironmentDisabled)
		case errors.Is(f.abErr, nexus.ErrServiceLocked):
			f.setHalt(nexus.HaltServiceLocked)
		}
		return nil, f.abErr
	}
	return f.abResults, nil
}

func (f *fakeClient) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.abCalls
}

func newFake(flags map[string]bool, configs map[string]any) *NexusProvider {
	return newFakeWith(&fakeClient{flags: flags, configs: configs})
}

// newFakeWith wraps a prepared fake in a provider configured exactly as New
// would configure it, so the tests exercise the real defaults.
func newFakeWith(client *fakeClient) *NexusProvider {
	return newProvider(client, providerConfig{
		ttl:     defaultTargetingTTL,
		maxKeys: defaultMaxTargetingKeys,
		log:     slog.New(slog.DiscardHandler),
	})
}

// targeted builds an evaluation context carrying a targeting key.
func targeted(key string, attrs map[string]any) of.FlattenedContext {
	out := of.FlattenedContext{of.TargetingKey: key}
	for name, value := range attrs {
		out[name] = value
	}
	return out
}

var ctx = context.Background()
var evalCtx of.FlattenedContext

// -- BooleanEvaluation --------------------------------------------------------

func TestBooleanEvaluation_Found(t *testing.T) {
	t.Parallel()
	p := newFake(map[string]bool{"ff.foo": true}, nil)
	got := p.BooleanEvaluation(ctx, "ff.foo", false, evalCtx)
	if got.Value != true {
		t.Errorf("want true, got %v", got.Value)
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %q", got.Reason)
	}
	if got.Error() != nil {
		t.Errorf("want no error, got %v", got.Error())
	}
}

// An absent flag is FLAG_NOT_FOUND, not a successful STATIC resolution of the
// caller's default. Reporting success made a mistyped flag name indistinguishable
// from a deliberate false.
func TestBooleanEvaluation_Missing(t *testing.T) {
	t.Parallel()
	p := newFake(nil, nil)
	got := p.BooleanEvaluation(ctx, "ff.missing", true, evalCtx)
	if got.Value != true {
		t.Errorf("want the caller default true, got %v", got.Value)
	}
	if got.Reason != of.DefaultReason {
		t.Errorf("want DefaultReason on flag miss, got %q", got.Reason)
	}
	if got.Error() == nil {
		t.Fatal("want a FLAG_NOT_FOUND resolution error, got none")
	}
	// ResolutionError keeps its code unexported and has no accessor; Error()
	// renders it as "CODE: message", so the prefix is the assertable form.
	if msg := got.ResolutionError.Error(); !strings.HasPrefix(msg, string(of.FlagNotFoundCode)) {
		t.Errorf("want a %s error, got %q", of.FlagNotFoundCode, msg)
	}
}

// -- StringEvaluation ---------------------------------------------------------

func TestStringEvaluation_Found(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"app.name": "nexus"})
	got := p.StringEvaluation(ctx, "app.name", "default", evalCtx)
	if got.Value != "nexus" {
		t.Errorf("want nexus, got %q", got.Value)
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %q", got.Reason)
	}
	if got.Variant != "nexus" {
		t.Errorf("want variant nexus, got %q", got.Variant)
	}
}

func TestStringEvaluation_Missing(t *testing.T) {
	t.Parallel()
	p := newFake(nil, nil)
	got := p.StringEvaluation(ctx, "missing.key", "default", evalCtx)
	if got.Value != "default" {
		t.Errorf("want default, got %q", got.Value)
	}
	if got.Reason != of.DefaultReason {
		t.Errorf("want DefaultReason, got %q", got.Reason)
	}
	if got.ResolutionError.Error() == "" {
		t.Error("want FLAG_NOT_FOUND error, got empty")
	}
}

func TestStringEvaluation_TypeMismatch(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"rate": float64(3.14)})
	got := p.StringEvaluation(ctx, "rate", "default", evalCtx)
	if got.Value != "default" {
		t.Errorf("want default on type mismatch, got %q", got.Value)
	}
	if got.Reason != of.ErrorReason {
		t.Errorf("want ErrorReason, got %q", got.Reason)
	}
	if got.ResolutionError.Error() == "" {
		t.Error("want TYPE_MISMATCH error, got empty")
	}
}

// -- FloatEvaluation ----------------------------------------------------------

func TestFloatEvaluation_Found_Float64(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"rate.limit": float64(99.5)})
	got := p.FloatEvaluation(ctx, "rate.limit", 0, evalCtx)
	if got.Value != 99.5 {
		t.Errorf("want 99.5, got %v", got.Value)
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %q", got.Reason)
	}
}

func TestFloatEvaluation_Found_Float32(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"scale": float32(1.5)})
	got := p.FloatEvaluation(ctx, "scale", 0, evalCtx)
	if got.Value != float64(float32(1.5)) {
		t.Errorf("want float64(float32(1.5)), got %v", got.Value)
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %q", got.Reason)
	}
}

func TestFloatEvaluation_Missing(t *testing.T) {
	t.Parallel()
	p := newFake(nil, nil)
	got := p.FloatEvaluation(ctx, "missing.float", 1.0, evalCtx)
	if got.Value != 1.0 {
		t.Errorf("want 1.0, got %v", got.Value)
	}
	if got.Reason != of.DefaultReason {
		t.Errorf("want DefaultReason, got %q", got.Reason)
	}
	if got.ResolutionError.Error() == "" {
		t.Error("want FLAG_NOT_FOUND error, got empty")
	}
}

func TestFloatEvaluation_TypeMismatch(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"label": "hello"})
	got := p.FloatEvaluation(ctx, "label", 0, evalCtx)
	if got.Value != 0 {
		t.Errorf("want 0 default, got %v", got.Value)
	}
	if got.Reason != of.ErrorReason {
		t.Errorf("want ErrorReason, got %q", got.Reason)
	}
	if got.ResolutionError.Error() == "" {
		t.Error("want TYPE_MISMATCH error, got empty")
	}
}

// -- IntEvaluation ------------------------------------------------------------

func TestIntEvaluation_Found_Float64(t *testing.T) {
	t.Parallel()
	// JSON numbers are decoded as float64 by encoding/json
	p := newFake(nil, map[string]any{"max.retries": float64(5)})
	got := p.IntEvaluation(ctx, "max.retries", 0, evalCtx)
	if got.Value != 5 {
		t.Errorf("want 5, got %v", got.Value)
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %q", got.Reason)
	}
}

func TestIntEvaluation_Found_Int64(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"timeout.ms": int64(3000)})
	got := p.IntEvaluation(ctx, "timeout.ms", 0, evalCtx)
	if got.Value != 3000 {
		t.Errorf("want 3000, got %v", got.Value)
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %q", got.Reason)
	}
}

func TestIntEvaluation_Missing(t *testing.T) {
	t.Parallel()
	p := newFake(nil, nil)
	got := p.IntEvaluation(ctx, "missing.int", 42, evalCtx)
	if got.Value != 42 {
		t.Errorf("want 42, got %v", got.Value)
	}
	if got.Reason != of.DefaultReason {
		t.Errorf("want DefaultReason, got %q", got.Reason)
	}
	if got.ResolutionError.Error() == "" {
		t.Error("want FLAG_NOT_FOUND error, got empty")
	}
}

func TestIntEvaluation_TypeMismatch(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"label": "hello"})
	got := p.IntEvaluation(ctx, "label", 0, evalCtx)
	if got.Value != 0 {
		t.Errorf("want 0 default, got %v", got.Value)
	}
	if got.Reason != of.ErrorReason {
		t.Errorf("want ErrorReason, got %q", got.Reason)
	}
	if got.ResolutionError.Error() == "" {
		t.Error("want TYPE_MISMATCH error, got empty")
	}
}

// -- ObjectEvaluation ---------------------------------------------------------

func TestObjectEvaluation_Found(t *testing.T) {
	t.Parallel()
	obj := map[string]any{"host": "localhost", "port": float64(5432)}
	p := newFake(nil, map[string]any{"db.config": obj})
	got := p.ObjectEvaluation(ctx, "db.config", nil, evalCtx)
	if got.Value == nil {
		t.Error("want non-nil value")
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %q", got.Reason)
	}
}

func TestObjectEvaluation_Missing(t *testing.T) {
	t.Parallel()
	p := newFake(nil, nil)
	got := p.ObjectEvaluation(ctx, "missing.obj", map[string]any{}, evalCtx)
	if got.Reason != of.DefaultReason {
		t.Errorf("want DefaultReason, got %q", got.Reason)
	}
	if got.ResolutionError.Error() == "" {
		t.Error("want FLAG_NOT_FOUND error, got empty")
	}
}

// -- Metadata / Hooks ---------------------------------------------------------

func TestMetadata(t *testing.T) {
	t.Parallel()
	p := newFake(nil, nil)
	if p.Metadata().Name != "Nexus" {
		t.Errorf("want Nexus, got %q", p.Metadata().Name)
	}
}

func TestHooks(t *testing.T) {
	t.Parallel()
	p := newFake(nil, nil)
	if p.Hooks() != nil {
		t.Error("want nil hooks")
	}
}

// -- json.Number: the type config numbers actually arrive as -------------------

// The SDK decodes config numbers as json.Number rather than float64, because
// float64 cannot hold an integer above 2^53 exactly. These tests use that type
// (the ones above use plain Go numerics, which the provider still accepts for the
// benefit of hand-built doubles).

func TestIntEvaluation_JSONNumber(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"max.retries": json.Number("5")})
	got := p.IntEvaluation(ctx, "max.retries", 1, evalCtx)
	if got.Value != 5 {
		t.Errorf("want 5, got %v", got.Value)
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %v", got.Reason)
	}
}

// TestIntEvaluation_RejectsFractional: 3.7 is not 3. Truncating it while reporting
// StaticReason would hand the caller a wrong number with nothing to indicate it.
func TestIntEvaluation_RejectsFractional(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"rate": json.Number("3.7")})
	got := p.IntEvaluation(ctx, "rate", 99, evalCtx)
	if got.Value != 99 {
		t.Errorf("want the default 99 on a type mismatch, got %v", got.Value)
	}
	if got.Reason != of.ErrorReason {
		t.Errorf("want ErrorReason, got %v", got.Reason)
	}
	if got.ResolutionError.Error() == "" {
		t.Error("want a TYPE_MISMATCH error")
	}
}

// TestIntEvaluation_RejectsOutOfRange: converting an out-of-range float to an
// integer is implementation-defined in Go, so the value is refused rather than
// silently mangled.
func TestIntEvaluation_RejectsOutOfRange(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"huge": json.Number("999999999999999999999999")})
	got := p.IntEvaluation(ctx, "huge", 7, evalCtx)
	if got.Value != 7 || got.Reason != of.ErrorReason {
		t.Errorf("want the default with ErrorReason, got %v / %v", got.Value, got.Reason)
	}
}

// TestIntEvaluation_ExactAbove2Pow53 is the value that motivated the change:
// through float64 it would come back as 9007199254740992.
func TestIntEvaluation_ExactAbove2Pow53(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"snowflake": json.Number("9007199254740993")})
	got := p.IntEvaluation(ctx, "snowflake", 0, evalCtx)
	if got.Value != 9007199254740993 {
		t.Errorf("want 9007199254740993 exactly, got %v", got.Value)
	}
}

func TestFloatEvaluation_JSONNumber(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"rate": json.Number("3.14")})
	got := p.FloatEvaluation(ctx, "rate", 0, evalCtx)
	if got.Value != 3.14 {
		t.Errorf("want 3.14, got %v", got.Value)
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %v", got.Reason)
	}
}

func TestFloatEvaluation_RejectsNonNumber(t *testing.T) {
	t.Parallel()
	p := newFake(nil, map[string]any{"rate": "not-a-number"})
	got := p.FloatEvaluation(ctx, "rate", 1.5, evalCtx)
	if got.Value != 1.5 || got.Reason != of.ErrorReason {
		t.Errorf("want the default with ErrorReason, got %v / %v", got.Value, got.Reason)
	}
}

// -- Targeted boolean evaluation ----------------------------------------------

// The contract these tests pin, in one place: a targeting key routes the
// evaluation through the AB endpoint; no targeting key does not; one request
// serves every known flag and every later evaluation inside the TTL; and neither
// an absent add-on nor a failed request is ever allowed to collapse the answer to
// the caller's default.

func TestTargeted_CallsEvaluateABAndReportsTargetingMatch(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags:     map[string]bool{"ff.foo": false},
		abResults: map[string]bool{"ff.foo": true},
	}
	p := newFakeWith(fake)

	got := p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-1", map[string]any{"plan": "pro"}))

	if !got.Value {
		t.Errorf("want the targeted value true, got %v", got.Value)
	}
	if got.Reason != of.TargetingMatchReason {
		t.Errorf("want TargetingMatchReason, got %q", got.Reason)
	}
	if got.Error() != nil {
		t.Errorf("want no error, got %v", got.Error())
	}
	if fake.calls() != 1 {
		t.Errorf("want 1 evaluate-ab call, got %d", fake.calls())
	}
	if fake.abUsers[0] != "user-1" {
		t.Errorf("want user-1 as the user id, got %q", fake.abUsers[0])
	}
	if fake.abAttrs[0]["plan"] != "pro" {
		t.Errorf("want plan=pro in the attributes, got %v", fake.abAttrs[0])
	}
}

func TestTargeted_NoTargetingKey_UsesSnapshotAndMakesNoCall(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags:     map[string]bool{"ff.foo": true},
		abResults: map[string]bool{"ff.foo": false},
	}
	p := newFakeWith(fake)

	got := p.BooleanEvaluation(ctx, "ff.foo", false, of.FlattenedContext{"plan": "pro"})

	if !got.Value {
		t.Errorf("want the snapshot value true, got %v", got.Value)
	}
	if got.Reason != of.StaticReason {
		t.Errorf("want StaticReason, got %q", got.Reason)
	}
	if fake.calls() != 0 {
		t.Errorf("want no evaluate-ab call without a targeting key, got %d", fake.calls())
	}
}

// A flag the snapshot does not know must not reach the endpoint at all: the
// backend answers false for an unknown key, which would override a true default
// while claiming a successful targeted evaluation.
func TestTargeted_UnknownFlag_IsNotFoundAndMakesNoCall(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags:     map[string]bool{"ff.known": true},
		abResults: map[string]bool{"ff.unknown": false},
	}
	p := newFakeWith(fake)

	got := p.BooleanEvaluation(ctx, "ff.unknown", true, targeted("user-1", nil))

	if !got.Value {
		t.Errorf("want the caller default true, got %v", got.Value)
	}
	if got.Reason != of.DefaultReason {
		t.Errorf("want DefaultReason, got %q", got.Reason)
	}
	if fake.calls() != 0 {
		t.Errorf("want no evaluate-ab call for an unknown flag, got %d", fake.calls())
	}
}

func TestTargeted_SecondEvaluationInsideTTLIsCached(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags:     map[string]bool{"ff.foo": false},
		abResults: map[string]bool{"ff.foo": true},
	}
	p := newFakeWith(fake)
	evalCtx := targeted("user-1", nil)

	first := p.BooleanEvaluation(ctx, "ff.foo", false, evalCtx)
	second := p.BooleanEvaluation(ctx, "ff.foo", false, evalCtx)

	if first.Reason != of.TargetingMatchReason {
		t.Errorf("first: want TargetingMatchReason, got %q", first.Reason)
	}
	if second.Reason != of.CachedReason {
		t.Errorf("second: want CachedReason, got %q", second.Reason)
	}
	if !second.Value {
		t.Errorf("second: want true, got %v", second.Value)
	}
	if fake.calls() != 1 {
		t.Errorf("want 1 call for two evaluations, got %d", fake.calls())
	}
}

// One request per user, not per flag: this is what makes a per-user provider
// affordable for an application that reads several flags while serving a request.
func TestTargeted_TwoFlagsForOneUserCostOneCall(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags:     map[string]bool{"ff.a": false, "ff.b": false},
		abResults: map[string]bool{"ff.a": true, "ff.b": true},
	}
	p := newFakeWith(fake)
	evalCtx := targeted("user-1", nil)

	a := p.BooleanEvaluation(ctx, "ff.a", false, evalCtx)
	b := p.BooleanEvaluation(ctx, "ff.b", false, evalCtx)

	if !a.Value || !b.Value {
		t.Errorf("want both true, got a=%v b=%v", a.Value, b.Value)
	}
	if fake.calls() != 1 {
		t.Fatalf("want 1 call for two flags, got %d", fake.calls())
	}
	if len(fake.abKeys[0]) != 2 {
		t.Errorf("want both flag keys in the single request, got %v", fake.abKeys[0])
	}
}

func TestTargeted_ExpiredMemoRefetches(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags:     map[string]bool{"ff.foo": false},
		abResults: map[string]bool{"ff.foo": true},
	}
	p := newFakeWith(fake)
	evalCtx := targeted("user-1", nil)

	p.BooleanEvaluation(ctx, "ff.foo", false, evalCtx)

	// Advance the memo's clock past the TTL rather than sleeping for it.
	base := time.Now().Add(defaultTargetingTTL + time.Second)
	p.memo.now = func() time.Time { return base }

	got := p.BooleanEvaluation(ctx, "ff.foo", false, evalCtx)
	if got.Reason != of.TargetingMatchReason {
		t.Errorf("want a fresh TargetingMatchReason after expiry, got %q", got.Reason)
	}
	if fake.calls() != 2 {
		t.Errorf("want 2 calls once the memo expired, got %d", fake.calls())
	}
}

// A transport failure must not become an error resolution: the OpenFeature SDK
// answers an error by returning the caller's default, so a flag that is genuinely
// on would evaluate off because of one failed request.
func TestTargeted_TransportFailure_ServesSnapshotAsStale(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags: map[string]bool{"ff.foo": true},
		abErr: errors.New("dial tcp: connection refused"),
	}
	p := newFakeWith(fake)

	got := p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-1", nil))

	if !got.Value {
		t.Errorf("want the snapshot value true, got %v", got.Value)
	}
	if got.Reason != staleReason {
		t.Errorf("want STALE, got %q", got.Reason)
	}
	if got.Error() != nil {
		t.Errorf("a STALE resolution is a success and must carry no error, got %v", got.Error())
	}
}

// A switched-off environment leaves the targeted answer unavailable: the snapshot is
// stale, and a second identity inside the window must not reach the backend.
func TestTargeted_EnvironmentDisabled_ServesStaleAndHoldsFurtherCalls(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags: map[string]bool{"ff.foo": true},
		abErr: fmt.Errorf("evaluate-ab: %w", nexus.ErrEnvironmentDisabled),
	}
	p := newFakeWith(fake)

	first := p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-1", nil))
	if !first.Value || first.Reason != staleReason {
		t.Errorf("want the snapshot value true as STALE, got %v %q", first.Value, first.Reason)
	}
	if first.Error() != nil {
		t.Errorf("a STALE resolution carries no error, got %v", first.Error())
	}
	second := p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-2", nil))
	if second.Reason != staleReason {
		t.Errorf("want STALE while held, got %q", second.Reason)
	}
	if fake.calls() != 1 {
		t.Errorf("want the second identity held, got %d calls", fake.calls())
	}
}

// An absent add-on makes the snapshot authoritative, not stale - and the
// suppression that follows must be a throttle, not a latch.
func TestTargeted_AddonMissing_ServesSnapshotAndSuppressesFurtherCalls(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags: map[string]bool{"ff.foo": true},
		abErr: nexus.ErrABAddonNotAvailable,
	}
	p := newFakeWith(fake)
	evalCtx := targeted("user-1", nil)

	first := p.BooleanEvaluation(ctx, "ff.foo", false, evalCtx)
	if !first.Value {
		t.Errorf("want the snapshot value true, got %v", first.Value)
	}
	if first.Reason != of.StaticReason {
		t.Errorf("want StaticReason for a project without the add-on, got %q", first.Reason)
	}

	// A different user, so the memo cannot be what prevents the second call.
	p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-2", nil))
	if fake.calls() != 1 {
		t.Errorf("want the second call suppressed, got %d calls", fake.calls())
	}

	// Past the suppression window the provider tries again: it throttles rather
	// than giving up for the life of the process.
	base := time.Now().Add(addonSuppression + time.Second)
	p.memo.now = func() time.Time { return base }
	p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-3", nil))
	if fake.calls() != 2 {
		t.Errorf("want a retry after the suppression window, got %d calls", fake.calls())
	}
}

func TestTargeted_AddonSuppressionClearsOnSuccess(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags: map[string]bool{"ff.foo": false},
		abErr: nexus.ErrABAddonNotAvailable,
	}
	p := newFakeWith(fake)

	p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-1", nil))
	if !p.memo.addonSuppressed() {
		t.Fatal("want the add-on suppressed after a 403")
	}

	// The project buys the add-on. Once a call succeeds, the suppression is gone
	// rather than waiting out its window.
	base := time.Now().Add(addonSuppression + time.Second)
	p.memo.now = func() time.Time { return base }
	fake.abErr = nil
	fake.abResults = map[string]bool{"ff.foo": true}

	got := p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-2", nil))
	if got.Reason != of.TargetingMatchReason {
		t.Errorf("want TargetingMatchReason once the add-on is active, got %q", got.Reason)
	}
	if p.memo.addonSuppressed() {
		t.Error("want the suppression cleared by a successful evaluation")
	}
}

// Concurrent misses for one user must coalesce: without the in-flight guard a
// burst of parallel evaluations on a cold entry produces a request each.
func TestTargeted_ConcurrentMissesCoalesceIntoOneCall(t *testing.T) {
	t.Parallel()
	gate := make(chan struct{})
	fake := &fakeClient{
		flags:     map[string]bool{"ff.foo": false},
		abResults: map[string]bool{"ff.foo": true},
		abGate:    gate,
	}
	p := newFakeWith(fake)
	evalCtx := targeted("user-1", nil)

	const goroutines = 8
	results := make(chan of.BoolResolutionDetail, goroutines)
	for range goroutines {
		go func() { results <- p.BooleanEvaluation(ctx, "ff.foo", false, evalCtx) }()
	}

	// Let every goroutine reach the memo before the single request completes.
	for fake.calls() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(gate)

	for range goroutines {
		got := <-results
		if !got.Value {
			t.Errorf("want true from every waiter, got %v", got.Value)
		}
	}
	if fake.calls() != 1 {
		t.Errorf("want 1 coalesced call for %d concurrent evaluations, got %d", goroutines, fake.calls())
	}
}

// A non-string attribute is dropped rather than converted: Nexus compares cohort
// values as strings and no conversion the provider could apply is lossless.
func TestTargeted_NonStringAttributesAreDropped(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags:     map[string]bool{"ff.foo": false},
		abResults: map[string]bool{"ff.foo": true},
	}
	p := newFakeWith(fake)

	p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-1", map[string]any{
		"plan":   "pro",
		"age":    30,
		"beta":   true,
		"nested": map[string]any{"a": 1},
	}))

	sent := fake.abAttrs[0]
	if sent["plan"] != "pro" {
		t.Errorf("want the string attribute forwarded, got %v", sent)
	}
	for _, name := range []string{"age", "beta", "nested"} {
		if _, present := sent[name]; present {
			t.Errorf("want %q dropped rather than converted, got %v", name, sent)
		}
	}
	if _, present := sent[of.TargetingKey]; present {
		t.Error("the targeting key must not be forwarded as a cohort attribute")
	}
}

// The memo is bounded: a long-lived provider evaluating for many users must not
// accumulate an entry per user for the process's life.
func TestTargeted_MemoIsBounded(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags:     map[string]bool{"ff.foo": true},
		abResults: map[string]bool{"ff.foo": true},
	}
	p := newProvider(fake, providerConfig{
		ttl:     defaultTargetingTTL,
		maxKeys: 3,
		log:     slog.New(slog.DiscardHandler),
	})

	for i := range 20 {
		p.BooleanEvaluation(ctx, "ff.foo", false, targeted(fmt.Sprintf("user-%d", i), nil))
	}

	p.memo.mu.Lock()
	held := len(p.memo.entries)
	p.memo.mu.Unlock()
	if held > 3 {
		t.Errorf("want at most 3 entries held, got %d", held)
	}
}

// Chunking: the endpoint rejects more than 200 keys per request, so a larger
// snapshot has to be split - and every chunk's results have to survive the merge.
func TestTargeted_SnapshotLargerThanTheRequestCapIsChunked(t *testing.T) {
	t.Parallel()
	flags := make(map[string]bool, 450)
	for i := range 450 {
		flags[fmt.Sprintf("ff.%d", i)] = false
	}
	fake := &fakeClient{flags: flags, abResults: map[string]bool{"ff.7": true}}
	p := newFakeWith(fake)

	got := p.BooleanEvaluation(ctx, "ff.7", false, targeted("user-1", nil))

	if fake.calls() != 3 {
		t.Errorf("want 450 keys split into 3 requests, got %d", fake.calls())
	}
	for i, keys := range fake.abKeys {
		if len(keys) > maxKeysPerRequest {
			t.Errorf("chunk %d carries %d keys, over the %d cap", i, len(keys), maxKeysPerRequest)
		}
	}
	if !got.Value {
		t.Errorf("want the value from whichever chunk carried it, got %v", got.Value)
	}
}

// A partial failure must not be merged into a half-targeted answer.
func TestTargeted_ChunkFailureFallsBackWholesale(t *testing.T) {
	t.Parallel()
	flags := make(map[string]bool, 250)
	for i := range 250 {
		flags[fmt.Sprintf("ff.%d", i)] = true
	}
	fake := &fakeClient{flags: flags, abErr: errors.New("connection reset")}
	p := newFakeWith(fake)

	got := p.BooleanEvaluation(ctx, "ff.7", false, targeted("user-1", nil))
	if got.Reason != staleReason {
		t.Errorf("want STALE for a failed chunk, got %q", got.Reason)
	}
	if !got.Value {
		t.Errorf("want the snapshot value true, got %v", got.Value)
	}
}

// ── Reacting to a configuration change ───────────────────────────────────────

// A snapshot change drops the memoised targeted answers. They hold what the AB
// endpoint said about the previous configuration, and a rollout percentage or a
// cohort rule can move without any snapshot value moving with it.
func TestSnapshotChange_InvalidatesTheTargetingMemo(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{
		flags:     map[string]bool{"ff.foo": true},
		abResults: map[string]bool{"ff.foo": true},
	}
	p := newFakeWith(fake)
	defer p.Close()

	first := p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-1", nil))
	if first.Reason != of.TargetingMatchReason {
		t.Fatalf("first evaluation reason = %q", first.Reason)
	}
	if cached := p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-1", nil)); cached.Reason != of.CachedReason {
		t.Fatalf("second evaluation should have been CACHED, got %q", cached.Reason)
	}
	if got := fake.calls(); got != 1 {
		t.Fatalf("EvaluateAB calls before the change = %d, want 1", got)
	}

	fake.notifySnapshotChange(map[string]bool{"ff.foo": false})

	after := p.BooleanEvaluation(ctx, "ff.foo", false, targeted("user-1", nil))
	if after.Reason == of.CachedReason {
		t.Error("the memo survived a configuration change, so a stale targeted value is still served")
	}
	if got := fake.calls(); got != 2 {
		t.Errorf("EvaluateAB calls after the change = %d, want 2 - the memo should have been re-fetched", got)
	}
}

// The provider implements the OpenFeature EventHandler contract and emits
// PROVIDER_CONFIGURATION_CHANGED naming the flags whose value moved.
func TestSnapshotChange_EmitsProviderConfigChange(t *testing.T) {
	t.Parallel()
	var _ of.EventHandler = (*NexusProvider)(nil)

	fake := &fakeClient{flags: map[string]bool{"ff.a": true, "ff.b": false}}
	p := newFakeWith(fake)
	defer p.Close()

	fake.notifySnapshotChange(map[string]bool{"ff.a": false, "ff.c": true})

	select {
	case event := <-p.EventChannel():
		if event.EventType != of.ProviderConfigChange {
			t.Errorf("event type = %q, want %q", event.EventType, of.ProviderConfigChange)
		}
		if event.ProviderName != "Nexus" {
			t.Errorf("provider name = %q", event.ProviderName)
		}
		want := []string{"ff.a", "ff.b", "ff.c"} // a changed, b removed, c added
		if !slices.Equal(event.FlagChanges, want) {
			t.Errorf("FlagChanges = %v, want %v", event.FlagChanges, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no configuration-change event was emitted")
	}
}

// A change that moves no flag value emits nothing: the event exists so a consumer
// can react to a flag change, and a config-only sync is not one.
func TestSnapshotChange_NoFlagMovedEmitsNothing(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{flags: map[string]bool{"ff.a": true}}
	p := newFakeWith(fake)
	defer p.Close()

	fake.notifySnapshotChange(map[string]bool{"ff.a": true})

	select {
	case event := <-p.EventChannel():
		t.Errorf("an unchanged flag set emitted %v", event)
	case <-time.After(200 * time.Millisecond):
	}
}

// The send never blocks the client's sync goroutine, even with nobody reading.
func TestSnapshotChange_UnreadEventsDoNotBlockTheClient(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{flags: map[string]bool{"ff.a": true}}
	p := newFakeWith(fake)
	defer p.Close()

	done := make(chan struct{})
	go func() {
		for i := range 50 {
			fake.notifySnapshotChange(map[string]bool{"ff.a": i%2 == 0})
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a notification blocked on the unread event channel")
	}
}

// Close releases the subscription and is idempotent.
func TestClose_ReleasesTheSubscription(t *testing.T) {
	t.Parallel()
	fake := &fakeClient{flags: map[string]bool{"ff.a": true}}
	p := newFakeWith(fake)

	p.Close()
	p.Close()

	fake.mu.Lock()
	subs := len(fake.subscribers)
	fake.mu.Unlock()
	if subs != 0 {
		t.Errorf("subscribers after Close = %d, want 0", subs)
	}
}

// ── The constructor ──────────────────────────────────────────────────────────

// NewProvider reports an invalid option instead of ending the host process.
func TestNewProvider_ReportsInvalidOptions(t *testing.T) {
	t.Parallel()
	for name, opt := range map[string]Option{
		"zero TTL":     WithTargetingTTL(0),
		"negative TTL": WithTargetingTTL(-time.Second),
		"zero maxKeys": WithMaxTargetingKeys(0),
		"nil logger":   WithLogger(nil),
	} {
		t.Run(name, func(t *testing.T) {
			p, err := NewProvider(&nexus.Client{}, opt)
			if err == nil {
				t.Fatal("want an error, got none")
			}
			if p != nil {
				t.Error("want a nil provider alongside the error")
			}
		})
	}
}

func TestNewProvider_RejectsANilClient(t *testing.T) {
	t.Parallel()
	if _, err := NewProvider(nil); err == nil {
		t.Fatal("want an error for a nil client")
	}
}

// New stays the Must-style form: same conditions, panic instead of an error.
func TestNew_PanicsWhereNewProviderReports(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("New should panic on an invalid option")
		}
	}()
	New(&nexus.Client{}, WithTargetingTTL(0))
}
