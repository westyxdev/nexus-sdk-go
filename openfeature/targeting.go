package openfeature

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

// Defaults for the targeting memo. Both are configurable through New's options.
const (
	// defaultTargetingTTL bounds how long a targeted result is reused. Thirty
	// seconds keeps a cohort change from appearing not to take effect while
	// collapsing a per-request burst into at most two calls a minute per user.
	defaultTargetingTTL = 30 * time.Second

	// defaultMaxTargetingKeys bounds how many users the memo holds at once. A
	// long-lived singleton evaluating for many users would otherwise accumulate
	// an entry per user for the process's life.
	defaultMaxTargetingKeys = 10_000

	// addonSuppression is how long the provider stops calling evaluate-ab after
	// the backend reports the AB Testing add-on is not active. It is a throttle,
	// not a latch: a project that buys the add-on starts getting targeted
	// results within this window with nothing to restart.
	addonSuppression = 5 * time.Minute

	// maxKeysPerRequest is the backend's documented cap for one evaluate-ab
	// call. A larger snapshot is split across successive requests.
	maxKeysPerRequest = 200
)

// evaluateABFunc is the subset of the client's EvaluateAB that the memo needs.
type evaluateABFunc func(ctx context.Context, keys []string, userID string, attributes map[string]string) (map[string]bool, error)

// errProviderShutDown answers an evaluation that reaches the memo after Shutdown.
var errProviderShutDown = errors.New("nexus/openfeature: the provider is shut down")

// fetchTimeout bounds one shared evaluate-ab fetch. It runs detached from the
// context of whichever evaluation started it, so it needs a bound of its own.
const fetchTimeout = 10 * time.Second

// memoEntry is one evaluation context's evaluated flag set, with the instant it
// stops being reusable.
type memoEntry struct {
	key     string
	values  map[string]bool
	expires time.Time
}

// targetingMemo caches evaluate-ab results per evaluation context - the targeting
// key together with its attributes (memoKey).
//
// It exists because the plain flag getter is a map read while evaluate-ab is a
// network call: without it, an application evaluating flags per request would go
// from zero round trips to one per evaluation. The OpenFeature specification
// anticipates provider-side caching - CACHED is in the reason set precisely for
// a value served from a provider cache - so this is sanctioned rather than a
// workaround.
//
// Properties beyond the caching itself:
//
//   - One request per context, not per flag: a miss fetches every flag key the
//     local snapshot holds.
//   - Concurrent misses for the same context coalesce into one request, which
//     runs detached from the caller that started it: that caller giving up does
//     not fail the others.
//   - Least-recently-used eviction in O(1), bounded by maxKeys.
//   - A generation, bumped by every snapshot change: a fetch started before the
//     change never stores what the previous configuration said.
type targetingMemo struct {
	ttl     time.Duration
	maxKeys int
	now     func() time.Time

	mu       sync.Mutex
	gen      uint64
	lru      *list.List // of *memoEntry, most recently used at the front
	entries  map[string]*list.Element
	inflight map[string]*fetch

	// addonMissingUntil suppresses calls after an add-on-not-available answer.
	// Zero means not suppressed.
	addonMissingUntil time.Time

	// fetches tracks the detached fetch goroutines; stop ends them on shutdown.
	// stopped, guarded by mu, refuses new fetches once shutdown has begun, so no
	// fetch registers after its Wait.
	stopped bool
	fetches sync.WaitGroup
	stopCtx context.Context
	stop    context.CancelFunc
}

// fetch is one in-flight evaluate-ab call that later arrivals wait on rather
// than duplicating.
type fetch struct {
	done   chan struct{}
	values map[string]bool
	err    error
}

func newTargetingMemo(ttl time.Duration, maxKeys int) *targetingMemo {
	stopCtx, stop := context.WithCancel(context.Background())
	return &targetingMemo{
		ttl:      ttl,
		maxKeys:  maxKeys,
		now:      time.Now,
		lru:      list.New(),
		entries:  make(map[string]*list.Element),
		inflight: make(map[string]*fetch),
		stopCtx:  stopCtx,
		stop:     stop,
	}
}

// lookup returns a live entry's value for one flag.
//
// The second result reports whether the entry was live and carried the key: a live
// entry without it means the flag was absent from the snapshot when the entry was
// built, which the caller must not treat as a targeted false.
func (m *targetingMemo) lookup(key, flagKey string) (value bool, present bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	elem, ok := m.entries[key]
	if !ok {
		return false, false
	}
	entry := elem.Value.(*memoEntry)
	if m.now().After(entry.expires) {
		m.lru.Remove(elem)
		delete(m.entries, key)
		return false, false
	}
	m.lru.MoveToFront(elem)
	value, present = entry.values[flagKey]
	return value, present
}

// generation is the current snapshot generation.
func (m *targetingMemo) generation() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen
}

// size is the number of entries held.
func (m *targetingMemo) size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

// store records one context's answer if it belongs to the current generation,
// evicting the least recently used entry when the memo is full.
func (m *targetingMemo) store(key string, gen uint64, values map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if gen != m.gen {
		return
	}
	expires := m.now().Add(m.ttl)
	if elem, ok := m.entries[key]; ok {
		entry := elem.Value.(*memoEntry)
		entry.values, entry.expires = values, expires
		m.lru.MoveToFront(elem)
		return
	}
	if len(m.entries) >= m.maxKeys {
		if oldest := m.lru.Back(); oldest != nil {
			m.lru.Remove(oldest)
			delete(m.entries, oldest.Value.(*memoEntry).key)
		}
	}
	m.entries[key] = m.lru.PushFront(&memoEntry{key: key, values: values, expires: expires})
}

// addonSuppressed reports whether a recent answer said the AB Testing add-on is
// not active, so the provider should serve the snapshot without a request.
func (m *targetingMemo) addonSuppressed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.addonMissingUntil.IsZero() && m.now().Before(m.addonMissingUntil)
}

// suppressAddon starts a suppression window after an add-on-not-available answer.
func (m *targetingMemo) suppressAddon() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addonMissingUntil = m.now().Add(addonSuppression)
}

// clearAddonSuppression is called on any successful evaluation. Clearing on
// success - rather than only letting the window lapse - is what stops the
// suppression from behaving like a latch.
func (m *targetingMemo) clearAddonSuppression() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addonMissingUntil = time.Time{}
}

// fetchOnce runs evaluate-ab for one context, or joins the call already running
// for it, and returns what it answered - or the caller's own context error if the
// caller stops waiting first.
//
// The call runs on its own goroutine, on the starting caller's context values
// without its cancellation, bounded by fetchTimeout and by shutdown. A successful
// answer is stored with the generation it started in, so a snapshot change while
// it ran discards it. Its in-flight entry is removed and its waiters released even
// if evaluate panics.
func (m *targetingMemo) fetchOnce(
	ctx context.Context,
	key string,
	keys []string,
	targetingKey string,
	attributes map[string]string,
	evaluate evaluateABFunc,
) (map[string]bool, error) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil, errProviderShutDown
	}
	f, joined := m.inflight[key]
	if !joined {
		f = &fetch{done: make(chan struct{})}
		m.inflight[key] = f
		gen := m.gen
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		stop := context.AfterFunc(m.stopCtx, cancel) //nolint:contextcheck // the fetch is bounded by provider shutdown on purpose
		m.fetches.Go(func() {
			defer cancel()
			defer stop()
			defer func() {
				if r := recover(); r != nil {
					f.values, f.err = nil, fmt.Errorf("nexus/openfeature: evaluate-ab panicked: %v", r)
				}
				if f.err == nil {
					m.store(key, gen, f.values)
				}
				m.mu.Lock()
				delete(m.inflight, key)
				m.mu.Unlock()
				close(f.done)
			}()
			f.values, f.err = evaluateAll(fetchCtx, keys, targetingKey, attributes, evaluate)
		})
	}
	m.mu.Unlock()

	select {
	case <-f.done:
		return f.values, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// shutdown cancels every fetch in flight and waits for them, or for ctx.
func (m *targetingMemo) shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.stopped = true
	m.mu.Unlock()
	m.stop()
	done := make(chan struct{})
	go func() {
		m.fetches.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// evaluateAll evaluates every key for one user, splitting the request at the
// backend's per-call cap.
//
// A partial failure fails the whole call: serving a merge of one successful chunk
// and one missing chunk would hand back a targeted answer for some flags and a
// stale one for others inside a single evaluation, with the reason code claiming
// both were targeted.
func evaluateAll(
	ctx context.Context,
	keys []string,
	targetingKey string,
	attributes map[string]string,
	evaluate evaluateABFunc,
) (map[string]bool, error) {
	if len(keys) == 0 {
		// The endpoint's keys field is required and rejects an empty array, and
		// there is nothing to evaluate anyway.
		return map[string]bool{}, nil
	}

	out := make(map[string]bool, len(keys))
	for start := 0; start < len(keys); start += maxKeysPerRequest {
		end := min(start+maxKeysPerRequest, len(keys))
		chunk, err := evaluate(ctx, keys[start:end], targetingKey, attributes)
		if err != nil {
			return nil, err
		}
		for key, value := range chunk {
			out[key] = value
		}
	}
	return out, nil
}

// isAddonMissing reports whether an evaluate-ab error is the add-on gate rather
// than a transport or server failure. The two get different treatment: an absent
// add-on means the snapshot is authoritative, a transport failure means it is
// merely the best available answer.
func isAddonMissing(err error) bool {
	return errors.Is(err, nexus.ErrABAddonNotAvailable)
}

func isEnvironmentDisabled(err error) bool {
	return errors.Is(err, nexus.ErrEnvironmentDisabled)
}

func isServiceLocked(err error) bool {
	return errors.Is(err, nexus.ErrServiceLocked)
}

// invalidateAll drops every memoised answer and starts a new generation.
//
// Called when the client reports that its snapshot changed: the entries hold what
// the AB endpoint said about the previous configuration, and a rollout percentage
// or a cohort rule can move without any snapshot value moving with it. A fetch in
// flight is answered to its waiters but, carrying the old generation, not stored.
func (m *targetingMemo) invalidateAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gen++
	m.entries = make(map[string]*list.Element)
	m.lru.Init()
}
