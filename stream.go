package nexus

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	streamPath      = "/v1/stream"
	backoffInitial  = 1 * time.Second
	backoffMax      = 30 * time.Second
	maxStreamErrors = 3

	// authExpiringEvent is the SSE control event name the backend emits ~5 min
	// before the WIF session JWT expires. The SDK reacts by refreshing the
	// session pre-emptively so the next reconnect uses a fresh token. The
	// event does NOT trigger a /sync call and is NOT surfaced through OnEvent.
	authExpiringEvent = "auth_expiring"
)

var sseEventTypes = map[string]bool{
	"resync":         true,
	"config.created": true,
	"config.updated": true,
	"config.deleted": true,
	"flag.created":   true,
	"flag.updated":   true,
	"flag.toggled":   true,
	"flag.deleted":   true,
	"secret.created": true,
	"secret.updated": true,
	"secret.deleted": true,
}

// errStreamClosedByServer is returned by connectAndReadStream when the server
// closes the stream cleanly (no transport error, no context cancellation).
// runStream treats it as a normal reconnect trigger.
var errStreamClosedByServer = errors.New("stream closed by server")

// errStreamRateLimitedRetryAfter is returned by connectAndReadStream when the
// server replied with HTTP 429 AND included a parseable Retry-After header.
// runStream sleeps the embedded duration (clamped 5s-5min) and reconnects.
// On 429 without a Retry-After header, the function returns errStreamFallback
// instead and the SDK schedules a reconnect using the polling reconnect schedule.
type errStreamRateLimitedRetryAfter struct {
	retryAfter time.Duration
}

// errStreamFallback is returned by connectAndReadStream when the stream
// enters fallback mode due to a 429 with no Retry-After header.
// connectAndReadStream already calls OnFallback before returning this error;
// runStream sleeps the reconnect schedule and continues.
type errStreamFallback struct{ reason string }

func (e *errStreamFallback) Error() string {
	return fmt.Sprintf("stream fallback (reason=%s)", e.reason)
}

var defaultPollingReconnectSchedule = []time.Duration{
	5 * time.Minute, 10 * time.Minute, 20 * time.Minute,
	40 * time.Minute, 60 * time.Minute,
}

// Bounds on a single SSE reconnect-schedule entry, in minutes.
const (
	minCooldownMinutes = 1
	maxCooldownMinutes = 1440 // 24 hours
)

// resolvePollingSchedule validates Config.SSEReconnectCooldown once and converts
// it to durations. Called by NewClient.
//
// An out-of-range entry is an error rather than something to clamp: a schedule
// the SDK quietly rewrote would look accepted while behaving differently from
// what was written, and the divergence would only show up minutes into a
// fallback. A nil slice selects the default; a non-nil empty one is a mistake
// worth reporting rather than treating as nil.
func resolvePollingSchedule(raw []int) ([]time.Duration, error) {
	if raw == nil {
		return defaultPollingReconnectSchedule, nil
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("nexus: SSEReconnectCooldown is empty - leave it nil for the default schedule %v, or give at least one interval in minutes", defaultPollingReconnectSchedule)
	}
	out := make([]time.Duration, len(raw))
	for i, m := range raw {
		if m < minCooldownMinutes || m > maxCooldownMinutes {
			return nil, fmt.Errorf("nexus: SSEReconnectCooldown[%d] = %d is out of range - each interval must be between %d and %d minutes", i, m, minCooldownMinutes, maxCooldownMinutes)
		}
		out[i] = time.Duration(m) * time.Minute
	}
	return out, nil
}

func pollingScheduleAt(schedule []time.Duration, attempt int) time.Duration {
	if attempt >= len(schedule) {
		return schedule[len(schedule)-1]
	}
	return schedule[attempt]
}

func (e *errStreamRateLimitedRetryAfter) Error() string {
	return fmt.Sprintf("stream rate-limited; retry after %s", e.retryAfter)
}

// parseRetryAfter returns (duration, true) when the header is a positive
// delta-seconds integer. Returns (0, false) on empty/malformed input.
// The caller is expected to clamp to a sane range.
func parseRetryAfter(header string) (time.Duration, bool) {
	if header == "" {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(header))
	if err != nil || n <= 0 {
		return 0, false
	}
	// A time.Duration is an int64 of nanoseconds, so a delta-seconds value above
	// roughly 9.2e9 overflows the multiplication and comes back negative - which
	// reads as "retry immediately". The header is server-controlled, so the guard
	// belongs here rather than only in the clamp at the call site.
	if int64(n) > maxRetryAfterSeconds {
		return maxRetryAfterDuration, true
	}
	return time.Duration(n) * time.Second, true
}

const (
	// maxRetryAfterSeconds is the largest delta-seconds value that survives
	// conversion to a duration.
	maxRetryAfterSeconds = int64(math.MaxInt64) / int64(time.Second)
	// maxRetryAfterDuration is what a larger value reports: still "wait", which is
	// what the header said, and clampRetryAfter pins it to the ceiling.
	maxRetryAfterDuration = time.Duration(math.MaxInt64)
)

// clampRetryAfter clamps a parsed Retry-After value to [5s, 5min] so that a
// hostile or buggy server cannot make the SDK sleep indefinitely or hammer
// the endpoint on a 1s Retry-After.
func clampRetryAfter(d time.Duration) time.Duration {
	if d < 5*time.Second {
		return 5 * time.Second
	}
	if d > 5*time.Minute {
		return 5 * time.Minute
	}
	return d
}

type quarantineBody struct {
	Error     string `json:"error"`
	Reason    string `json:"reason"`
	ExpiresAt string `json:"expires_at"`
}

func parseQuarantineBody(body []byte) (string, time.Time, bool) {
	var qb quarantineBody
	if err := json.Unmarshal(body, &qb); err != nil || qb.Error != "quarantined" {
		return "", time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, qb.ExpiresAt)
	if err != nil {
		return "", time.Time{}, false
	}
	return qb.Reason, t, true
}

// Stream timing.
const (
	// streamStableAfter is how long a connection has to stay up before it counts
	// as recovered. A connection that drops sooner is a failure like any other, so
	// a stream that flaps - up, a resync, down - backs off instead of reconnecting
	// (and resyncing) every second.
	streamStableAfter = 30 * time.Second

	// streamHeaderTimeout bounds the connect, TLS and response-header phase on any
	// transport, the consumer's included. The idle deadline only starts once
	// headers have arrived.
	streamHeaderTimeout = 30 * time.Second

	// maxSSELineBytes bounds one SSE line. The SDK reads only event names; a
	// longer line is a broken or hostile stream and ends the connection.
	maxSSELineBytes = 64 << 10
)

// Reasons the client cancels its own stream read, carried as the read context's
// cause so the loop can tell them apart from a transport failure.
var (
	errStreamIdle          = errors.New("stream read: no data or keepalive within the idle deadline - connection assumed dead")
	errStreamHeaderTimeout = errors.New("stream connect: no response header within the deadline")
	errStreamHeld          = errors.New("stream closed: the backend asked the client to hold")
	errStreamRestart       = errors.New("stream restarted on a renewed session")
)

// runStream keeps the SSE connection to GET /v1/stream open and syncs on every
// event it carries. NewClient starts it on a goroutine the client owns; Close stops
// it.
//
// Before every connect it consults the client's hold state and waits a hold out:
// a hold learned on any path - a sync, an evaluation, a write, the token exchange,
// the stream itself - stops the stream too. After a transport failure it backs off
// 1 s, 2 s, 4 s ... 30 s with jitter; after 3 consecutive failures it calls
// OnFallback("max-errors") and waits the reconnect schedule (default 5, 10, 20,
// 40, 60 minutes). A 429 without Retry-After maps to OnFallback("rate-limited")
// and the same schedule. A connection resets the failure count only once it has
// stayed up for streamStableAfter.
func (c *Client) runStream(ctx context.Context) {
	st := &streamBackoff{backoff: backoffInitial, schedule: c.pollingSchedule}

	worker := &streamSyncWorker{c: c, wake: make(chan uint64, 1)}
	//nolint:contextcheck // the worker is bound to this stream's ctx, captured in the closure
	c.goBackground("stream-sync", func(context.Context) { worker.run(ctx) })

	sleeper := newCtxSleeper(ctx)
	defer sleeper.stop()

	for ctx.Err() == nil {
		if delay, held := c.streamHoldDelay(); held {
			if !sleeper.sleep(delay) {
				return
			}
			continue
		}

		uptime, err := c.connectAndReadStream(ctx, worker)
		if err == nil || ctx.Err() != nil {
			c.obsDisconnected(nil)
			return
		}
		if delay, ok := c.nextStreamDelay(st, err, uptime); ok && !sleeper.sleep(delay) {
			return
		}
	}
}

// streamHoldDelay reports whether a backend hold is active and how long it lasts.
func (c *Client) streamHoldDelay() (time.Duration, bool) {
	now := c.clock()
	reason, until := c.holds.active(now)
	if reason == HaltNone {
		return 0, false
	}
	c.streamLog.Info("stream held by the backend - reconnect scheduled", "halt_reason", reason, "until", until)
	return until.Sub(now), true
}

// ctxSleeper waits on one reused timer, ending early when ctx does.
type ctxSleeper struct {
	ctx   context.Context
	timer *time.Timer
}

func newCtxSleeper(ctx context.Context) *ctxSleeper {
	t := time.NewTimer(time.Hour)
	t.Stop()
	return &ctxSleeper{ctx: ctx, timer: t}
}

// sleep waits d and reports true, or false once ctx is done.
func (s *ctxSleeper) sleep(d time.Duration) bool {
	s.timer.Reset(d)
	select {
	case <-s.ctx.Done():
		return false
	case <-s.timer.C:
		return true
	}
}

func (s *ctxSleeper) stop() { s.timer.Stop() }

// streamBackoff is the reconnect state runStream carries between connections.
type streamBackoff struct {
	backoff         time.Duration
	failures        int
	pollingAttempts int
	schedule        []time.Duration
}

// nextStreamDelay reports the observer, updates st after a connection ended with
// err, and returns how long to wait before the next connect - or wait=false to
// go straight back to the loop top, where an active hold is waited out.
func (c *Client) nextStreamDelay(st *streamBackoff, err error, uptime time.Duration) (delay time.Duration, wait bool) {
	if errors.Is(err, errStreamRestart) || errors.Is(err, errStreamHeld) || errIsHold(err) {
		c.obsDisconnected(nil)
		return 0, false
	}

	if uptime >= streamStableAfter {
		st.pollingAttempts, st.failures, st.backoff = 0, 0, backoffInitial
	}

	if delay, ok := c.throttleDelay(err, st.schedule, &st.pollingAttempts, &st.failures); ok {
		c.obsDisconnected(nil)
		return delay, true
	}

	c.obsDisconnected(err)
	st.failures++
	c.streamLog.Error("stream transport error",
		"attempt", st.failures, "max_attempts", maxStreamErrors, "error", err)

	if st.failures >= maxStreamErrors {
		c.streamLog.Info("consecutive transport errors reached - falling back to TTL polling",
			"errors", maxStreamErrors)
		c.obsFallback(FallbackReasonMaxErrors)
		delay := pollingScheduleAt(st.schedule, st.pollingAttempts)
		st.pollingAttempts++
		st.failures, st.backoff = 0, backoffInitial
		c.streamLog.Info("stream reconnect scheduled", "delay", delay)
		return delay, true
	}

	c.obsReconnectAttempt(st.failures)
	delay = jitter(st.backoff)
	st.backoff = min(st.backoff*2, backoffMax)
	return delay, true
}

// jitter spreads a backoff over [d/2, d], so clients of a restarted backend do not
// reconnect in lockstep.
func jitter(d time.Duration) time.Duration {
	half := d / 2
	if half <= 0 {
		return d
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(half)+1))
	if err != nil {
		return d
	}
	return half + time.Duration(n.Int64())
}

// throttleDelay recognises the error classes that mean "wait, then reconnect" rather
// than "a transport failure happened", and returns how long to wait: a parseable
// Retry-After, or the reconnect schedule after a fallback (which also resets the
// failure count). Anything else is a transport error for the caller.
func (c *Client) throttleDelay(err error, schedule []time.Duration, pollingAttempts, failures *int) (time.Duration, bool) {
	var rateLimited *errStreamRateLimitedRetryAfter
	if errors.As(err, &rateLimited) {
		return rateLimited.retryAfter, true
	}
	var isFallback *errStreamFallback
	if errors.As(err, &isFallback) {
		delay := pollingScheduleAt(schedule, *pollingAttempts)
		*pollingAttempts++
		*failures = 0
		c.streamLog.Info("stream fell back to TTL polling - reconnect scheduled",
			"reason", isFallback.reason, "delay", delay)
		return delay, true
	}
	return 0, false
}

// classifyStreamStatus turns a non-200 stream response into the error the loop acts
// on, and returns nil for a 200. Every refusal is classified once, which records
// its hold; a 429 additionally distinguishes a parseable Retry-After from none.
func (c *Client) classifyStreamStatus(resp *http.Response) error {
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, errorBodyBytes))
	drain(resp)
	now := c.clock()

	if resp.StatusCode == http.StatusTooManyRequests {
		if _, _, ok := parseQuarantineBody(rawBody); ok {
			return c.classifyBody(opStream, resp.StatusCode, rawBody, now)
		}
		c.obsFallback(FallbackReasonRateLimited)
		raw, ok := parseRetryAfter(resp.Header.Get("Retry-After"))
		if !ok {
			c.streamLog.Info("stream rate-limited with no Retry-After header - reconnect scheduled from the cooldown schedule")
			return &errStreamFallback{reason: FallbackReasonRateLimited}
		}
		delay := clampRetryAfter(raw)
		c.streamLog.Info("stream rate-limited - honouring Retry-After", "delay", delay)
		return &errStreamRateLimitedRetryAfter{retryAfter: delay}
	}

	err := c.classifyBody(opStream, resp.StatusCode, rawBody, now)
	if errors.Is(err, ErrUnauthorized) && resp.Request != nil && c.rejectedSession(resp.Request) {
		// The session the stream carried was rejected: renew it and reconnect at
		// once, without a hold; a second rejection within a minute holds as usual.
		c.holds.forget(HaltUnauthorized)
		c.streamLog.Warn("the backend rejected the session - reconnecting on a renewed one")
		return errStreamRestart
	}
	switch {
	case errors.Is(err, ErrEnvironmentDisabled):
		c.obsFallback(FallbackReasonEnvironmentDisabled)
	case errors.Is(err, ErrServiceLocked):
		c.obsFallback(FallbackReasonServiceLocked)
	case errors.Is(err, ErrBilling):
		c.obsFallback(FallbackReasonBilling)
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrNotFound), errors.Is(err, ErrTenantDeleted):
		c.obsFallback(FallbackReasonHalted)
	}
	if errIsHold(err) {
		c.streamLog.Warn("stream refused - holding before the next connect", "error", err, "halt_reason", c.HaltReason())
	}
	return err
}

// currentRead is the cancel function of the read in progress and its generation.
type currentRead struct {
	gen    uint64
	cancel context.CancelCauseFunc
}

// restartStream ends the current stream read so the loop reconnects at once - on
// the session just renewed, for example. Not a failure: no backoff, no strike.
func (c *Client) restartStream() {
	c.cancelStreamRead(c.streamGen.Load(), errStreamRestart)
}

// cancelStreamRead cancels the read of generation gen with cause. A request from an
// older generation - a callback that outlived the read it was about - is ignored.
func (c *Client) cancelStreamRead(gen uint64, cause error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.read.cancel != nil && c.read.gen == gen {
		c.read.cancel(cause)
	}
}

// connectAndReadStream runs one connection: connect, classify, read until the stream
// ends. It returns how long the connection was up (zero when it never came up) and
// why it ended: nil when ctx was cancelled, one of the errStream* causes for an end
// the client chose, or the transport error.
func (c *Client) connectAndReadStream(ctx context.Context, worker *streamSyncWorker) (time.Duration, error) {
	readCtx, cancelRead := context.WithCancelCause(ctx)
	defer cancelRead(nil)
	gen := c.streamGen.Add(1)
	c.readMu.Lock()
	c.read = currentRead{gen: gen, cancel: cancelRead}
	c.readMu.Unlock()
	defer func() {
		c.readMu.Lock()
		if c.read.gen == gen {
			c.read = currentRead{}
		}
		c.readMu.Unlock()
	}()

	req, err := c.newRequest(readCtx, http.MethodGet, c.streamURL, nil)
	if err != nil {
		return 0, fmt.Errorf("building stream request: %w", err)
	}
	if err := c.applyAuth(readCtx, req); err != nil {
		return 0, fmt.Errorf("applying stream auth: %w", err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")

	// The header deadline works on any transport. Stop returning false means the
	// callback has run or is running, so the read context is being cancelled: the
	// response, even a 200, is treated as late.
	headerTimer := time.AfterFunc(streamHeaderTimeout, func() { cancelRead(errStreamHeaderTimeout) })
	resp, err := c.streamClient.Do(req)
	timedOut := !headerTimer.Stop()
	if err != nil {
		if cause := context.Cause(readCtx); ctx.Err() == nil && cause != nil {
			return 0, cause
		}
		if ctx.Err() != nil {
			return 0, nil
		}
		return 0, fmt.Errorf("stream connection: %w", err)
	}
	defer resp.Body.Close()
	if timedOut {
		return 0, errStreamHeaderTimeout
	}

	if err := c.classifyStreamStatus(resp); err != nil {
		return 0, err
	}

	connectedAt := c.clock()
	c.streamLog.Info("stream connected")
	c.streamConnected.Store(true)
	defer c.streamConnected.Store(false)
	c.obsConnected()

	// Idle watchdog: the backend sends a keepalive every 30 s, so silence beyond a
	// few intervals is a connection reaped without a close. Every line resets it.
	var idle *time.Timer
	if c.streamIdleTimeout > 0 {
		idle = time.AfterFunc(c.streamIdleTimeout, func() { cancelRead(errStreamIdle) })
		defer idle.Stop()
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 4096), maxSSELineBytes)
	c.readSSELines(readCtx, scanner, idle, worker, gen)
	uptime := c.clock().Sub(connectedAt)

	if ctx.Err() != nil {
		return uptime, nil
	}
	if cause := context.Cause(readCtx); cause != nil {
		return uptime, cause
	}
	if err := scanner.Err(); err != nil {
		return uptime, fmt.Errorf("stream read: %w", err)
	}
	return uptime, errStreamClosedByServer
}

// readSSELines consumes the SSE line grammar until the stream ends or readCtx is
// cancelled, handing each complete event to dispatchEvent. Every line resets the
// idle timer, keepalive comments included.
func (c *Client) readSSELines(readCtx context.Context, scanner *bufio.Scanner, idle *time.Timer, worker *streamSyncWorker, gen uint64) {
	currentEvent := ""
	for scanner.Scan() {
		if idle != nil {
			idle.Reset(c.streamIdleTimeout)
		}
		if readCtx.Err() != nil {
			return
		}
		kind, name := classifySSELine(scanner.Text())
		switch kind {
		case sseLineEventEnd:
			c.dispatchEvent(currentEvent, worker, gen) //nolint:contextcheck // dispatch only queues work; the worker and the renewal own their contexts
			currentEvent = ""
		case sseLineEventName:
			currentEvent = name
		case sseLineIgnored:
		}
	}
}

// sseLineKind is what one line of an SSE stream means to this reader.
type sseLineKind int

const (
	// sseLineIgnored covers a keepalive comment and every field the SDK does not
	// act on: id:, data: and retry: carry nothing it needs, because every event
	// triggers a full sync.
	sseLineIgnored sseLineKind = iota
	// sseLineEventEnd is the blank line that terminates an event.
	sseLineEventEnd
	// sseLineEventName is an event: field, carrying the name.
	sseLineEventName
)

// classifySSELine classifies one line. Split out from the read loop so it can be
// fuzzed: it is a hand-written parser over bytes a server controls, and it is the
// only part of the loop that does not need a connection.
func classifySSELine(line string) (sseLineKind, string) {
	switch {
	case line == "":
		return sseLineEventEnd, ""
	case strings.HasPrefix(line, ":"):
		return sseLineIgnored, ""
	default:
		if after, ok := strings.CutPrefix(line, "event:"); ok {
			return sseLineEventName, strings.TrimSpace(after)
		}
		return sseLineIgnored, ""
	}
}

// dispatchEvent handles one fully-buffered SSE event identified by name.
//
//   - auth_expiring: renew the WIF session (and, once renewed, reopen the stream on
//     it); not surfaced to the observer, no sync.
//   - any name in sseEventTypes: OnEvent, then ask the sync worker for a sync. The
//     reader never waits for the sync.
//   - any other name: ignored.
func (c *Client) dispatchEvent(eventName string, worker *streamSyncWorker, gen uint64) {
	if eventName == "" {
		return
	}
	if eventName == authExpiringEvent {
		c.streamLog.Debug("received auth_expiring - renewing the session")
		c.triggerSessionRefresh() //nolint:contextcheck // renewal runs on the client-lifetime context by design
		return
	}
	if !sseEventTypes[eventName] {
		return
	}
	c.obsEvent(eventName)
	c.streamLog.Debug("received event - requesting a sync", "event", eventName)
	worker.request(gen)
}

// streamSyncWorker runs the syncs stream events ask for, one at a time and off the
// reader: at most one in flight and one queued, however many events arrive.
type streamSyncWorker struct {
	c    *Client
	wake chan uint64 // buffered 1: the queued request, carrying its stream generation
}

// request queues a sync without blocking. A request already queued covers this one.
func (w *streamSyncWorker) request(gen uint64) {
	select {
	case w.wake <- gen:
	default:
	}
}

func (w *streamSyncWorker) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case gen := <-w.wake:
			w.syncFor(ctx, gen)
		}
	}
}

// syncFor runs one stream-triggered sync. It is background work, so it sends nothing
// during any hold; a hold it learns closes the stream of the generation that asked.
func (w *streamSyncWorker) syncFor(ctx context.Context, gen uint64) {
	c := w.c
	if reason, _ := c.holds.active(c.clock()); reason != HaltNone {
		return
	}
	err := c.Sync(ctx)
	if err == nil {
		return
	}
	c.streamLog.Error("event-triggered sync failed", "error", err)
	if errIsHold(err) {
		c.cancelStreamRead(gen, errStreamHeld)
	}
}
