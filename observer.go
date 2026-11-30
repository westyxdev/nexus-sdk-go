package nexus

import (
	"fmt"
	"runtime/debug"
	"time"
)

// StreamObserver is the structured callback interface that lets a consumer
// observe the SSE stream's lifecycle without scraping log output.
//
// It is opt-in: leave Config.Observer nil and the SDK uses NoopStreamObserver,
// at zero overhead. When set, the SDK calls into the observer at well-defined
// moments during the SSE lifecycle:
//
//   - OnConnected fires once each time the SDK successfully receives 200 OK
//     on GET /v1/stream and is ready to read events.
//   - OnDisconnected fires when an active stream connection ends - either
//     because the server closed it, a transport error occurred, or the
//     context was cancelled. The argument carries the underlying error if
//     any (nil for clean shutdown).
//   - OnEvent fires for every recognised SSE event before the SDK runs the
//     event-triggered sync. The argument is the event name (e.g.
//     "config.updated", "flag.toggled", "resync"). Unknown event names are
//     not surfaced through OnEvent.
//   - OnReconnectAttempt fires before the SDK sleeps on the backoff and
//     retries after a transport error. The argument is a 1-based attempt
//     counter (≤ the SDK's max-retries threshold, currently 3).
//   - OnFallback fires when the stream stops reconnecting for a while and the
//     cache is kept fresh by TTL polling alone. The argument is a short reason
//     code: "max-errors" (3 consecutive transport errors), "rate-limited" (429),
//     "environment-disabled" (403), "service-locked" (423), "billing" (402) or
//     "halted" (401, 404 or 410). Treat the field as open-ended; new reasons may
//     be added later.
//
// # Contract
//
// The SDK calls observer methods synchronously from its own goroutine.
// Observer methods MUST return promptly - the SDK does not protect against
// blocking observers and does not spawn goroutines around the calls. If your
// observer needs to do anything substantial (network I/O, mutex contention,
// disk writes), copy the argument and dispatch the work to your own
// goroutine before returning.
//
// A panic, by contrast, is contained: every call is made through a guard that
// recovers, logs the hook name and the stack, and carries on. This matters more
// in Go than the equivalent guard does elsewhere - a panic can only be recovered
// on the goroutine that raised it, and these calls happen on a goroutine the SDK
// started, so an unguarded panic in your callback would terminate the whole
// process rather than only the stream. A panicking hook is skipped for that one
// event; the stream stays up.
//
// The observer is independent of Logger. Logger continues to carry
// human-readable text for operators; the observer carries structured metrics
// for tooling. A consumer can set both, neither, or just one.
type StreamObserver interface {
	// OnConnected is called once each time GET /v1/stream returns 200 OK
	// and the SDK is ready to read events.
	OnConnected()

	// OnDisconnected is called when an active stream connection ends.
	// err is nil for clean shutdown (e.g. context cancellation) and non-nil
	// for transport errors or unexpected server-side closes.
	OnDisconnected(err error)

	// OnEvent is called for every recognised SSE event before the SDK runs
	// the event-triggered sync. name is the event-type token (e.g.
	// "config.updated"). Events whose name is not on the SDK's whitelist do
	// not trigger OnEvent.
	OnEvent(name string)

	// OnReconnectAttempt is called before the SDK sleeps on the backoff and
	// retries after a transport error. attempt is the 1-based consecutive
	// failure counter.
	OnReconnectAttempt(attempt int)

	// OnFallback is called when the stream stops reconnecting for a while and
	// the cache is kept fresh by TTL polling alone. See the type documentation
	// for the reasons; callers should treat unrecognised values as opaque.
	OnFallback(reason string)

	// OnQuarantined is called when the backend returns 429 with a quarantine
	// body. The SDK will not retry until ExpiresAt; it continues serving cache.
	OnQuarantined(reason string, expiresAt time.Time)
}

// NoopStreamObserver is the default observer used when Config.Observer is nil.
//
// Every method is deliberately empty. Having a do-nothing implementation rather than
// a nil check at each call site means the SDK's stream code has exactly one path,
// and the calls cost nothing measurable when no observer is configured.
type NoopStreamObserver struct{}

// OnConnected discards the event.
func (NoopStreamObserver) OnConnected() {
	// Intentionally empty - this is the do-nothing observer.
}

// OnDisconnected discards the event.
func (NoopStreamObserver) OnDisconnected(error) {
	// Intentionally empty - this is the do-nothing observer.
}

// OnEvent discards the event.
func (NoopStreamObserver) OnEvent(string) {
	// Intentionally empty - this is the do-nothing observer.
}

// OnReconnectAttempt discards the event.
func (NoopStreamObserver) OnReconnectAttempt(int) {
	// Intentionally empty - this is the do-nothing observer.
}

// OnFallback discards the event.
func (NoopStreamObserver) OnFallback(string) {
	// Intentionally empty - this is the do-nothing observer.
}

// OnQuarantined discards the event.
func (NoopStreamObserver) OnQuarantined(string, time.Time) {
	// Intentionally empty - this is the do-nothing observer.
}

// Sentinel reason values passed to StreamObserver.OnFallback.
const (
	FallbackReasonMaxErrors   = "max-errors"
	FallbackReasonRateLimited = "rate-limited"
	// FallbackReasonEnvironmentDisabled is a 403 environment_disabled on the stream.
	FallbackReasonEnvironmentDisabled = "environment-disabled"

	// FallbackReasonServiceLocked is a 423 service_locked on the stream.
	FallbackReasonServiceLocked = "service-locked"
)

// FallbackReasonQuarantined is provided as a string constant for use in
// application-layer logging. It is NOT passed to OnFallback - the quarantine
// path calls OnQuarantined instead.
const FallbackReasonQuarantined = "quarantined"

// dispatchObserver invokes one observer callback, absorbing and reporting a
// panic.
//
// Every observer call in the SDK goes through here, and nothing outside this
// file may touch c.observer directly - a shape test enforces that, because a
// single unguarded call site is enough to reintroduce the failure this prevents.
// Per the OpenTelemetry error-handling specification, a library must handle
// errors from callbacks it accepts and should log an error it suppresses.
func (c *Client) dispatchObserver(hook string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			c.streamLog.Error("observer callback panicked and was skipped",
				"hook", hook, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()
	fn()
}

func (c *Client) obsConnected() {
	c.dispatchObserver("OnConnected", c.observer.OnConnected)
}

func (c *Client) obsDisconnected(err error) {
	c.dispatchObserver("OnDisconnected", func() { c.observer.OnDisconnected(err) })
}

func (c *Client) obsEvent(name string) {
	c.dispatchObserver("OnEvent", func() { c.observer.OnEvent(name) })
}

func (c *Client) obsReconnectAttempt(attempt int) {
	c.dispatchObserver("OnReconnectAttempt", func() { c.observer.OnReconnectAttempt(attempt) })
}

func (c *Client) obsFallback(reason string) {
	c.dispatchObserver("OnFallback", func() { c.observer.OnFallback(reason) })
}

func (c *Client) obsQuarantined(reason string, expiresAt time.Time) {
	c.dispatchObserver("OnQuarantined", func() { c.observer.OnQuarantined(reason, expiresAt) })
}

// Fallback reasons for a stream refused with a hold (see Client.HaltReason).
const (
	// FallbackReasonHalted is a 401, 404 or 410 on the stream: the key, the service
	// or the tenant is not recognised; the stream holds and retries in five minutes.
	FallbackReasonHalted = "halted"

	// FallbackReasonBilling is a 402 on the stream.
	FallbackReasonBilling = "billing"
)
