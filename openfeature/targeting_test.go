package openfeature

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	of "github.com/open-feature/go-sdk/openfeature"
	nexus "github.com/westyxdev/nexus-sdk-go"
)

// planClient answers evaluate-ab by the "plan" attribute: pro users get true.
func planClient() *fakeClient {
	return &fakeClient{
		flags: map[string]bool{"f": false},
		abFunc: func(_ string, attrs map[string]string) map[string]bool {
			return map[string]bool{"f": attrs["plan"] == "pro"}
		},
	}
}

func TestMemo_AttributesAreIsolated(t *testing.T) {
	t.Parallel()
	client := planClient()
	p := newFakeWith(client)
	free := p.BooleanEvaluation(ctx, "f", false, targeted("u1", map[string]any{"plan": "free"}))
	pro := p.BooleanEvaluation(ctx, "f", false, targeted("u1", map[string]any{"plan": "pro"}))
	if free.Value || !pro.Value {
		t.Fatalf("free=%v pro=%v: one user's attributes changed and the memo served the other cohort", free.Value, pro.Value)
	}
	if n := client.calls(); n != 2 {
		t.Fatalf("%d evaluate-ab calls, want one per attribute set", n)
	}
}

func TestMemo_ConcurrentDifferentAttributesDoNotCoalesce(t *testing.T) {
	t.Parallel()
	client := planClient()
	gate := make(chan struct{})
	client.abGate = gate
	p := newFakeWith(client)
	var wg sync.WaitGroup
	results := make([]bool, 2)
	for i, plan := range []string{"free", "pro"} {
		wg.Go(func() {
			results[i] = p.BooleanEvaluation(ctx, "f", false, targeted("u1", map[string]any{"plan": plan})).Value
		})
	}
	waitUntil(t, func() bool { return client.calls() == 2 })
	close(gate)
	wg.Wait()
	if results[0] || !results[1] {
		t.Fatalf("results %v: concurrent evaluations with different attributes shared one request", results)
	}
}

func TestMemoKey_NoCollisions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		key   string
		attrs map[string]string
	}{
		{"a", map[string]string{"b": "c"}},
		{"ab", map[string]string{"": "c"}},
		{"a", map[string]string{"bc": ""}},
		{"a", map[string]string{"b": "c", "d": "e"}},
		{"a", nil},
		{"", map[string]string{"a": ""}},
	}
	seen := map[string]int{}
	for i, c := range cases {
		k := memoKey(c.key, c.attrs)
		if j, dup := seen[k]; dup {
			t.Fatalf("cases %d and %d share the memo key", j, i)
		}
		seen[k] = i
	}
	if memoKey("a", map[string]string{"x": "1", "y": "2"}) != memoKey("a", map[string]string{"y": "2", "x": "1"}) {
		t.Fatal("the memo key depends on map iteration order")
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		a, b := randomContext(rng), randomContext(rng)
		if fmt.Sprint(a) != fmt.Sprint(b) && memoKey(a.key, a.attrs) == memoKey(b.key, b.attrs) {
			t.Fatalf("collision: %+v vs %+v", a, b)
		}
	}
}

type ctxCase struct {
	key   string
	attrs map[string]string
}

func randomContext(rng *rand.Rand) ctxCase {
	alphabet := []string{"", "a", "b", "ab", "="}
	c := ctxCase{key: alphabet[rng.IntN(len(alphabet))], attrs: map[string]string{}}
	for range rng.IntN(3) {
		c.attrs[alphabet[rng.IntN(len(alphabet))]] = alphabet[rng.IntN(len(alphabet))]
	}
	return c
}

// O(1) per store: an evicting store costs the same in a 100-entry memo as in a
// 10 000-entry one. The ratio, not a wall-clock bound, so a slow or loaded runner
// (and -race) cannot fail it; an eviction that scans the memo would be ~100x. The
// two sizes alternate, so a burst of load hits one trial of each, not all of one.
func TestMemo_EvictionIsConstantTime(t *testing.T) {
	small, large := time.Duration(math.MaxInt64), time.Duration(math.MaxInt64)
	for range 3 {
		small = min(small, evictingStoreCost(t, 100))
		large = min(large, evictingStoreCost(t, 10_000))
	}
	ratio := float64(large) / float64(small)
	t.Logf("an evicting store: %s at 100 entries, %s at 10 000 (%.2fx)", small, large, ratio)
	if ratio > 4 {
		t.Fatalf("an evicting store costs %s at 10 000 entries vs %s at 100 (%.1fx)", large, small, ratio)
	}
}

// evictingStoreCost times 20 000 stores into a full memo of capacity entries, every
// one of them evicting. Collecting first keeps earlier garbage out of the timing.
func evictingStoreCost(t *testing.T, capacity int) time.Duration {
	t.Helper()
	values := map[string]bool{"f": true}
	m := newTargetingMemo(time.Minute, capacity)
	for i := range capacity {
		m.store("fill-"+strconv.Itoa(i), m.generation(), values)
	}
	runtime.GC()
	start := time.Now()
	for i := range 20_000 {
		m.store(strconv.Itoa(i), m.generation(), values)
	}
	elapsed := time.Since(start)
	if n := m.size(); n != capacity {
		t.Fatalf("memo holds %d entries, want the %d bound", n, capacity)
	}
	return elapsed
}

func TestMemo_LRUEvictsLeastRecentlyUsed(t *testing.T) {
	t.Parallel()
	m := newTargetingMemo(time.Minute, 2)
	v := map[string]bool{"f": true}
	m.store("a", m.generation(), v)
	m.store("b", m.generation(), v)
	if _, ok := m.lookup("a", "f"); !ok { // a is now the most recent
		t.Fatal("a missing")
	}
	m.store("c", m.generation(), v)
	if _, ok := m.lookup("b", "f"); ok {
		t.Fatal("b survived: the least recently used entry should have gone")
	}
	if _, ok := m.lookup("a", "f"); !ok {
		t.Fatal("a was evicted although it was used more recently than b")
	}
}

func TestMemo_LeaderCancellationDoesNotFailWaiters(t *testing.T) {
	t.Parallel()
	client := &fakeClient{flags: map[string]bool{"f": false}, abResults: map[string]bool{"f": true}}
	gate := make(chan struct{})
	client.abGate = gate
	p := newFakeWith(client)
	leaderCtx, cancel := context.WithCancel(context.Background())
	leader := make(chan of.BoolResolutionDetail, 1)
	go func() { leader <- p.BooleanEvaluation(leaderCtx, "f", false, targeted("u", nil)) }()
	waitUntil(t, func() bool { return client.calls() == 1 })
	var wg sync.WaitGroup
	waiters := make([]of.BoolResolutionDetail, 10)
	for i := range waiters {
		wg.Go(func() { waiters[i] = p.BooleanEvaluation(ctx, "f", false, targeted("u", nil)) })
	}
	time.Sleep(20 * time.Millisecond) // most waiters join the flight; a late one reads the memo
	cancel()
	if d := <-leader; d.Reason == of.TargetingMatchReason {
		t.Fatal("the cancelled leader waited for the request anyway")
	}
	close(gate)
	wg.Wait()
	// A joined waiter gets the shared answer, a late one the memo it stored: either
	// proves the request outlived the leader. A cancelled request stores nothing.
	for i, w := range waiters {
		if !w.Value || (w.Reason != of.TargetingMatchReason && w.Reason != of.CachedReason) {
			t.Errorf("waiter %d: %v %s - the leader's cancellation failed it", i, w.Value, w.Reason)
		}
	}
	if n := client.calls(); n != 1 {
		t.Fatalf("%d calls, want the one shared request", n)
	}
}

func TestMemo_PanicInEvaluateDoesNotWedgeKey(t *testing.T) {
	t.Parallel()
	client := &fakeClient{flags: map[string]bool{"f": false}, abResults: map[string]bool{"f": true}}
	client.abPanicOnce = true
	p := newFakeWith(client)
	first := p.BooleanEvaluation(ctx, "f", false, targeted("u", nil))
	if first.Reason != staleReason {
		t.Fatalf("a panicking evaluate-ab gave %s, want STALE", first.Reason)
	}
	done := make(chan of.BoolResolutionDetail, 1)
	go func() { done <- p.BooleanEvaluation(ctx, "f", false, targeted("u", nil)) }()
	select {
	case d := <-done:
		if !d.Value || d.Reason != of.TargetingMatchReason {
			t.Fatalf("after the panic: %v %s", d.Value, d.Reason)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the user's key is wedged after a panic")
	}
}

// A request that started before a snapshot change must not repopulate the memo
// with what the previous configuration said.
func TestMemo_StaleFetchAfterInvalidationIsNotStored(t *testing.T) {
	t.Parallel()
	client := &fakeClient{flags: map[string]bool{"f": false}, abResults: map[string]bool{"f": true}}
	gate := make(chan struct{})
	client.abGate = gate
	p := newFakeWith(client)
	var wg sync.WaitGroup
	for i := range 1000 {
		wg.Go(func() { p.BooleanEvaluation(ctx, "f", false, targeted(fmt.Sprint(i), nil)) })
	}
	waitUntil(t, func() bool { return client.calls() == 1000 })
	client.notifySnapshotChange(map[string]bool{"f": false})
	close(gate)
	wg.Wait()
	for i := range 1000 {
		if _, present := p.memo.lookup(memoKey(fmt.Sprint(i), map[string]string{}), "f"); present {
			t.Fatalf("user %d: a pre-change answer was stored after the change", i)
		}
	}
}

func TestProvider_ClientHoldServesStaleWithoutRequest(t *testing.T) {
	t.Parallel()
	for _, reason := range []nexus.HaltReason{nexus.HaltQuarantined, nexus.HaltServiceLocked, nexus.HaltEnvironmentDisabled,
		nexus.HaltBilling, nexus.HaltUnauthorized, nexus.HaltNotFound, nexus.HaltTenantDeleted} {
		client := &fakeClient{flags: map[string]bool{"f": true}, abResults: map[string]bool{"f": false}}
		client.setHalt(reason)
		p := newFakeWith(client)
		d := p.BooleanEvaluation(ctx, "f", false, targeted("u", nil))
		if !d.Value || d.Reason != staleReason || client.calls() != 0 {
			t.Errorf("%s: %v %s with %d calls, want the snapshot as STALE and no request", reason, d.Value, d.Reason, client.calls())
		}
		client.setHalt(nexus.HaltNone)
		if d := p.BooleanEvaluation(ctx, "f", false, targeted("u", nil)); d.Reason != of.TargetingMatchReason {
			t.Errorf("%s: after the hold cleared the provider still served %s", reason, d.Reason)
		}
	}
}

func TestProvider_CloseRacesSnapshotChange(t *testing.T) {
	t.Parallel()
	for range 2000 {
		client := &fakeClient{flags: map[string]bool{"f": true}}
		p := newFakeWith(client)
		var wg sync.WaitGroup
		wg.Go(func() { client.notifySnapshotChange(map[string]bool{"f": false}) })
		wg.Go(p.Close)
		wg.Wait()
	}
}

func TestProvider_ShutdownThroughOpenFeatureAPI(t *testing.T) {
	client := &fakeClient{flags: map[string]bool{"f": true}}
	p := newFakeWith(client)
	var _ of.StateHandler = p
	var _ of.ContextAwareStateHandler = p
	if err := of.SetNamedProviderAndWait("nexus-shutdown-test", p); err != nil {
		t.Fatal(err)
	}
	if client.subscriberCount() != 1 {
		t.Fatal("the provider did not subscribe")
	}
	// Replacing the provider shuts the old one down.
	if err := of.SetNamedProviderAndWait("nexus-shutdown-test", of.NoopProvider{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return client.subscriberCount() == 0 })
	select {
	case _, open := <-p.EventChannel():
		if open {
			t.Fatal("an event arrived after shutdown")
		}
	case <-time.After(time.Second):
		t.Fatal("the event channel stayed open after shutdown")
	}
}

func TestIntEvaluation_FloatBounds(t *testing.T) {
	t.Parallel()
	for _, v := range []float64{math.Ldexp(1, 63), math.NaN(), math.Inf(1), math.Inf(-1), 1e19} {
		p := newFake(nil, map[string]any{"n": v})
		if d := p.IntEvaluation(ctx, "n", 7, evalCtx); d.Error() == nil || d.Value != 7 {
			t.Errorf("IntEvaluation(%v) = %d, %v; want TYPE_MISMATCH", v, d.Value, d.Error())
		}
	}
	p := newFake(nil, map[string]any{"n": -math.Ldexp(1, 63)})
	if d := p.IntEvaluation(ctx, "n", 7, evalCtx); d.Error() != nil || d.Value != math.MinInt64 {
		t.Errorf("IntEvaluation(-2^63) = %d, %v", d.Value, d.Error())
	}
}

func TestFloatEvaluation_RefusesIntegerBeyond2Pow53(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		raw     string
		wantErr bool
	}{
		{"9007199254740993", true},
		{"-9007199254740993", true},
		{"9007199254740992", false},
		{"1.5", false},
		{"1e300", false},
	} {
		p := newFake(nil, map[string]any{"n": jsonNumber(tt.raw)})
		d := p.FloatEvaluation(ctx, "n", 0.5, evalCtx)
		if (d.Error() != nil) != tt.wantErr {
			t.Errorf("FloatEvaluation(%s) = %v, %v; wantErr %v", tt.raw, d.Value, d.Error(), tt.wantErr)
		}
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached within 5s")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// Shutdown racing evaluations never registers a fetch after the wait has begun.
func TestProvider_ShutdownRacesEvaluations(t *testing.T) {
	t.Parallel()
	for range 500 {
		client := &fakeClient{flags: map[string]bool{"f": false}, abResults: map[string]bool{"f": true}}
		p := newFakeWith(client)
		var wg sync.WaitGroup
		for i := range 4 {
			wg.Go(func() { p.BooleanEvaluation(ctx, "f", false, targeted(fmt.Sprint(i), nil)) })
		}
		wg.Go(p.Shutdown)
		wg.Wait()
		// After Shutdown no fetch may start.
		before := client.calls()
		if d := p.BooleanEvaluation(ctx, "f", false, targeted("late", nil)); d.Reason == of.TargetingMatchReason || client.calls() != before {
			t.Fatalf("an evaluation after Shutdown sent a request (%s)", d.Reason)
		}
	}
}
