package nexus

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// HaltReason names the hold currently stopping the client's background work - the
// TTL refresh, stream reconnects and stream-triggered syncs. HaltNone means none.
//
// Every hold is something the backend said: a quarantine or a lockdown (during
// which explicit calls are refused without a request as well), an environment
// switched off, an unpaid invoice, a key or service the backend does not
// recognise, or a deleted tenant. Each one ends on its own - a quarantine at its
// expiry, every other one after five minutes, when one background request probes
// again - and any successful sync clears all of them.
type HaltReason string

const (
	HaltNone                HaltReason = ""
	HaltQuarantined         HaltReason = "quarantined"          // 429 with a quarantine body
	HaltServiceLocked       HaltReason = "service_locked"       // 423 service_locked
	HaltEnvironmentDisabled HaltReason = "environment_disabled" // 403 environment_disabled
	HaltBilling             HaltReason = "billing"              // 402
	HaltUnauthorized        HaltReason = "unauthorized"         // 401
	HaltNotFound            HaltReason = "not_found"            // 404 from sync, the stream or the token exchange
	HaltTenantDeleted       HaltReason = "tenant_deleted"       // 410 tenant_deleted
)

const (
	// holdDuration is how long every hold except a quarantine lasts before one
	// background request probes again. Not jittered: it follows a refusal, not a
	// load spike, and a fixed interval is what the backend's guards expect.
	holdDuration = 5 * time.Minute

	// A quarantine's expires_at is server-controlled; it is honoured inside these
	// bounds so a hostile or broken value cannot freeze the client for centuries.
	minQuarantine = 5 * time.Second
	maxQuarantine = 24 * time.Hour
)

// Backend error codes the SDK acts on.
const (
	codeEnvironmentDisabled = "environment_disabled"
	codeServiceLocked       = "service_locked"
	codeTenantDeleted       = "tenant_deleted"
	codeABAddonNotActive    = "ab_testing add-on not active"
)

// holdState is the one record of what the backend has told the client to hold off
// on. Every path reads it; a reason keeps the latest end it was given, so a
// shorter hold learned later never cuts a longer one short.
type holdState struct {
	mu               sync.Mutex
	until            map[HaltReason]time.Time
	quarantineReason string
	// billingLatched backs BillingOverdue: set by a 402 and cleared only by a
	// successful sync, independently of the retry window ending.
	billingLatched bool
}

func (h *holdState) record(reason HaltReason, until time.Time, detail string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.until == nil {
		h.until = make(map[HaltReason]time.Time)
	}
	if until.After(h.until[reason]) {
		h.until[reason] = until
		if reason == HaltQuarantined {
			h.quarantineReason = detail
		}
	}
	if reason == HaltBilling {
		h.billingLatched = true
	}
}

// active reports the hold in force at now - the one ending last when several are -
// or HaltNone.
func (h *holdState) active(now time.Time) (HaltReason, time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	reason, latest := HaltNone, time.Time{}
	for r, until := range h.until {
		if now.Before(until) && until.After(latest) {
			reason, latest = r, until
		}
	}
	return reason, latest
}

// refusesExplicit returns the error an explicit call gets, without a request,
// during a quarantine or a lockdown; nil otherwise. The other holds let explicit
// calls through: they are how a caller probes for recovery.
func (h *holdState) refusesExplicit(op string, now time.Time) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if until := h.until[HaltQuarantined]; now.Before(until) {
		return &QuarantinedError{Reason: h.quarantineReason, ExpiresAt: until}
	}
	if until := h.until[HaltServiceLocked]; now.Before(until) {
		return &APIError{Op: op, StatusCode: http.StatusLocked, Code: codeServiceLocked}
	}
	return nil
}

func (h *holdState) billing() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.billingLatched
}

// clearOnSuccess forgets every hold: the backend has just answered normally.
func (h *holdState) clearOnSuccess() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.until = nil
	h.quarantineReason = ""
	h.billingLatched = false
}

// forget drops one reason - a 401 the client is about to retry on a renewed session.
func (h *holdState) forget(reason HaltReason) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.until, reason)
}

// HaltReason reports the hold currently stopping background work, or HaltNone.
func (c *Client) HaltReason() HaltReason {
	reason, _ := c.holds.active(c.clock())
	return reason
}

// clock reads the client's clock: time.Now, or the package tests' replacement.
func (c *Client) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *Client) holdFor() time.Duration {
	if c.holdInterval > 0 {
		return c.holdInterval
	}
	return holdDuration
}

// haltsOnAuthStatus reports whether a 404 from op means the service itself is
// unknown. A 404 from a write or from evaluate-ab names a missing resource instead.
func haltsOnNotFound(op string) bool {
	return op == opSync || op == opStream || op == opTokenExchange
}

// Operation names, as classifyResponse and APIError.Op see them.
const (
	opSync          = "sync"
	opStream        = "stream"
	opTokenExchange = "token-exchange"
	opEvaluateAB    = "evaluate-ab"
)

// classifyResponse maps one non-2xx response to its error and records the hold it
// implies. It reads a bounded part of the body and drains the rest of that bound,
// so the connection can be reused; it never echoes the body.
func (c *Client) classifyResponse(op string, resp *http.Response, now time.Time) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, errorBodyBytes))
	drain(resp)
	return c.classifyBody(op, resp.StatusCode, raw, now)
}

// classifyBody is classifyResponse once the body has been read; the stream calls it
// directly because it has its own use for a 429's headers.
func (c *Client) classifyBody(op string, status int, raw []byte, now time.Time) error {
	code := errorCode(raw)
	until := now.Add(c.holdFor())
	switch status {
	case http.StatusUnauthorized:
		c.holds.record(HaltUnauthorized, until, "")
		return ErrUnauthorized
	case http.StatusPaymentRequired:
		c.holds.record(HaltBilling, until, "")
		c.log.Error("payment required - throttling background sync and serving the last cache", "op", op, "retry_at", until)
		return ErrBilling
	case http.StatusNotFound:
		if haltsOnNotFound(op) {
			c.holds.record(HaltNotFound, until, "")
		}
		return ErrNotFound
	case http.StatusTooManyRequests:
		if reason, expiresAt, ok := parseQuarantineBody(raw); ok {
			expiresAt = clampQuarantine(expiresAt, now)
			c.holds.record(HaltQuarantined, expiresAt, reason)
			c.obsQuarantined(reason, expiresAt)
			c.log.Error("quarantined - serving the cache until it expires", "op", op, "reason", reason, "expires_at", expiresAt)
			return &QuarantinedError{Reason: reason, ExpiresAt: expiresAt}
		}
		return ErrRateLimited
	}

	apiErr := &APIError{Op: op, StatusCode: status, Code: code}
	switch {
	case apiErr.Is(ErrEnvironmentDisabled):
		c.holds.record(HaltEnvironmentDisabled, until, "")
	case apiErr.Is(ErrServiceLocked):
		c.holds.record(HaltServiceLocked, until, "")
	case apiErr.Is(ErrTenantDeleted):
		c.holds.record(HaltTenantDeleted, until, "")
	case status == http.StatusForbidden && op == opEvaluateAB && code == codeABAddonNotActive:
		return fmt.Errorf("%w (HTTP 403)", ErrABAddonNotAvailable)
	}
	return apiErr
}

// clampQuarantine bounds a server-sent quarantine end to [now+5s, now+24h].
func clampQuarantine(expiresAt, now time.Time) time.Time {
	switch {
	case expiresAt.Before(now.Add(minQuarantine)):
		return now.Add(minQuarantine)
	case expiresAt.After(now.Add(maxQuarantine)):
		return now.Add(maxQuarantine)
	}
	return expiresAt
}

// decodeBounded decodes a JSON response body read through the response bound.
func decodeBounded(resp *http.Response, v any) error {
	return json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(v)
}

// errorCode is the "error" string of a JSON error body, or "".
func errorCode(raw []byte) string {
	var body struct {
		Error any `json:"error"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return ""
	}
	s, _ := body.Error.(string)
	return s
}

// errIsHold reports whether err is one classifyBody recorded a hold for, which the
// background refresh must not also count as a transport failure.
func errIsHold(err error) bool {
	var q *QuarantinedError
	return errors.As(err, &q) ||
		errors.Is(err, ErrBilling) || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrEnvironmentDisabled) || errors.Is(err, ErrServiceLocked) || errors.Is(err, ErrTenantDeleted)
}
