package nexus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

const (
	// sessionRefreshWindow is how far before expiry the SDK renews the WIF session,
	// or half the session's lifetime when that is shorter - otherwise a session
	// issued for less than the window would be renewed on every request.
	sessionRefreshWindow = 60 * time.Second

	// minForcedRenewInterval rate-limits renewals the backend asks for with
	// auth_expiring, so a repeated event cannot start an exchange per event.
	minForcedRenewInterval = time.Minute

	// defaultSessionLifetime and maxSessionLifetime bound the backend's expires_in:
	// a missing or non-positive value keeps the backend's documented default, and a
	// huge one cannot overflow time.Duration or postpone renewal indefinitely.
	defaultSessionLifetime = time.Hour
	maxSessionLifetime     = 24 * time.Hour
)

// session holds the most recently obtained Nexus session JWT and its lifetime.
type session struct {
	token       string      // bearer token to send in Authorization header
	issued      time.Time   // when the SDK obtained it
	expires     time.Time   // absolute expiry time
	serviceKind string      // "frontend" or "backend"
	wifProvider WIFProvider // detected/used provider
}

// refreshWindow is how long before expiry a session of the given lifetime renews.
func refreshWindow(lifetime time.Duration) time.Duration {
	return min(sessionRefreshWindow, lifetime/2)
}

// needsRefresh reports whether the session is missing or inside its refresh window.
func (s *session) needsRefresh(now time.Time) bool {
	if s == nil {
		return true
	}
	return s.expires.Sub(now) < refreshWindow(s.expires.Sub(s.issued))
}

// sessionLifetime turns the backend's expires_in (seconds) into a bounded duration.
func sessionLifetime(expiresIn int64) time.Duration {
	switch {
	case expiresIn <= 0:
		return defaultSessionLifetime
	case expiresIn >= int64(maxSessionLifetime/time.Second):
		return maxSessionLifetime
	}
	return time.Duration(expiresIn) * time.Second
}

// refreshFlight is the one session refresh in progress; everyone else waits on it.
type refreshFlight struct {
	done chan struct{}
	err  error
}

// applyAuth sets the authentication header on req.
//
// With WIF it renews the session when it is missing or inside its refresh window,
// then sends "Authorization: Bearer <session>". Otherwise the static API key goes
// in X-Nexus-API-Key.
func (c *Client) applyAuth(ctx context.Context, req *http.Request) error {
	req.Host = c.host
	if c.wif != nil {
		if err := c.refreshSession(ctx, false); err != nil {
			return c.afterFailedRefresh(req, err)
		}
		if token := c.sessionToken(); token != "" {
			req.Header.Set(headerAuth, bearerPrefix+token)
			return nil
		}
	}
	if c.apiKey == "" {
		return ErrSessionExpired
	}
	req.Header.Set(headerAPIKey, c.apiKey)
	return nil
}

func (c *Client) sessionToken() string {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.session == nil {
		return ""
	}
	return c.session.token
}

// afterFailedRefresh decides what a request does when the session could not be
// renewed. Only a failure to reach the exchange - a transport error, a 5xx -
// falls back to the session still held, then to the API key. A refusal (401, 403,
// 404, 410, 423, a quarantine) is the backend's answer about this workload: it
// already recorded its hold and is returned as it is, never hidden behind another
// credential.
func (c *Client) afterFailedRefresh(req *http.Request, err error) error {
	if errors.Is(err, ErrWIFNotConfigured) || errors.Is(err, ErrClosed) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || isRefusal(err) {
		return err
	}

	now := c.clock()
	c.sessionMu.Lock()
	var token string
	var expiresIn time.Duration
	if c.session != nil {
		token, expiresIn = c.session.token, c.session.expires.Sub(now)
	}
	c.sessionMu.Unlock()

	switch {
	case token != "" && expiresIn > 0:
		c.wifLog.Warn("session refresh failed - using the current session until it expires",
			"error", err, "expires_in_seconds", int(expiresIn.Seconds()))
		req.Header.Set(headerAuth, bearerPrefix+token)
		return nil
	case c.apiKey != "":
		c.wifLog.Error("session refresh failed - falling back to the API key", "error", err)
		req.Header.Set(headerAPIKey, c.apiKey)
		return nil
	default:
		return fmt.Errorf("%w: %w", ErrSessionExpired, err)
	}
}

// isRefusal reports whether err is the backend refusing, as opposed to the exchange
// being unreachable or failing on the server side.
func isRefusal(err error) bool {
	if errIsHold(err) || errors.Is(err, ErrRateLimited) {
		return true
	}
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500
}

// refreshSession renews the WIF session when it needs it - or, with force, because
// the backend said it is about to expire (rate-limited to once a minute).
//
// One renewal runs at a time. It runs on its own goroutine, on the caller's context
// values without its cancellation, bounded by the client's lifetime and the request
// timeout - so a caller with a short deadline that gives up does not fail everyone
// else waiting for the same renewal. Every caller, the one that started it
// included, waits for it or for its own context.
func (c *Client) refreshSession(ctx context.Context, force bool) error {
	if c.wif == nil {
		return ErrWIFNotConfigured
	}
	now := c.clock()
	c.sessionMu.Lock()
	forcedTooSoon := force && !c.lastForced.IsZero() && now.Sub(c.lastForced) < minForcedRenewInterval
	if forcedTooSoon || (!force && !c.session.needsRefresh(now)) {
		c.sessionMu.Unlock()
		return nil
	}
	f := c.flight
	if f == nil {
		f = &refreshFlight{done: make(chan struct{})}
		c.flight = f
		if force {
			c.lastForced = now
		}
		exchangeCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		stop := context.AfterFunc(c.backgroundContext(), cancel) //nolint:contextcheck // bounded by the client's lifetime on purpose
		//nolint:contextcheck // the exchange runs on exchangeCtx, captured in the closure
		started := c.goBackground("session-exchange", func(context.Context) {
			defer cancel()
			defer stop()
			var s *session
			var err error
			// A panic in a consumer's TokenSource or ExchangePayload still ends the
			// flight, so the waiters are released and the next renewal can start.
			defer func() {
				if r := recover(); r != nil {
					s, err = nil, fmt.Errorf("%w: the token source panicked: %v", ErrWIFTokenExchangeFailed, r)
				}
				c.finishFlight(f, s, err)
			}()
			s, err = c.obtainSession(exchangeCtx)
		})
		if !started {
			cancel()
			stop()
			c.flight = nil
			c.sessionMu.Unlock()
			return ErrClosed
		}
	}
	c.sessionMu.Unlock()

	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// finishFlight installs the outcome of a renewal and releases its waiters.
func (c *Client) finishFlight(f *refreshFlight, s *session, err error) {
	c.sessionMu.Lock()
	if err == nil {
		c.session = s
	}
	c.flight = nil
	f.err = err
	c.sessionMu.Unlock()
	close(f.done)
	if err == nil && s.serviceKind != "" {
		c.mu.Lock()
		c.kind = s.serviceKind
		c.mu.Unlock()
	}
}

// obtainSession produces a new session: from the developer credential the CLI
// already holds, or through POST /v1/auth/token-exchange.
func (c *Client) obtainSession(ctx context.Context) (*session, error) {
	now := c.clock()
	// The developer provider hands over a session the Westyx CLI already
	// obtained; there is nothing to exchange. The source is re-read on every
	// renewal, so a credential renewed on disk is picked up without a restart.
	if c.wif.direct != nil {
		s, err := c.wif.direct(ctx)
		if err != nil {
			return nil, err
		}
		s.issued = now
		c.wifLog.Info("session loaded from an already-issued credential",
			"provider", c.wif.provider.String(), "expires_in_seconds", int(s.expires.Sub(now).Seconds()))
		return s, nil
	}

	cred, err := c.wif.exchange(ctx, c.exchangeTarget)
	if err != nil {
		return nil, err
	}
	if cred == nil {
		return nil, fmt.Errorf("%w: the exchange payload source returned no credential", ErrWIFTokenExchangeFailed)
	}
	request, err := cred.exchangeRequest()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("%w: marshalling token-exchange request: %w", ErrWIFTokenExchangeFailed, err)
	}
	req, err := c.newRequest(ctx, http.MethodPost, c.tokenExchangeURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: building token-exchange request: %w", ErrWIFTokenExchangeFailed, err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWIFTokenExchangeFailed, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		classified := c.classifyResponse(opTokenExchange, resp, c.clock())
		if errors.Is(classified, ErrUnauthorized) {
			return nil, classified
		}
		return nil, fmt.Errorf("%w: %w", ErrWIFTokenExchangeFailed, classified)
	}

	var tr tokenExchangeResponse
	if err := decodeBounded(resp, &tr); err != nil {
		return nil, fmt.Errorf("%w: decoding response: %w", ErrWIFTokenExchangeFailed, err)
	}
	if tr.SessionToken == "" {
		return nil, fmt.Errorf("%w: empty session_token in response", ErrWIFTokenExchangeFailed)
	}
	lifetime := sessionLifetime(tr.ExpiresIn)
	c.wifLog.Info("session refreshed",
		"provider", tr.WIFProvider, "kind", tr.ServiceKind, "expires_in_seconds", int(lifetime.Seconds()))
	return &session{
		token:       tr.SessionToken,
		issued:      now,
		expires:     now.Add(lifetime),
		serviceKind: tr.ServiceKind,
		wifProvider: tr.WIFProvider,
	}, nil
}

// triggerSessionRefresh renews the session in the background because the backend
// announced its expiry (auth_expiring), then reopens the stream on the new one.
func (c *Client) triggerSessionRefresh() {
	if c.wif == nil || c.closed.Load() {
		return
	}
	// Background work: nothing goes out while the backend holds this client.
	if reason, _ := c.holds.active(c.clock()); reason != HaltNone {
		return
	}
	c.goBackground("session-refresh", func(ctx context.Context) {
		before := c.sessionToken()
		if err := c.refreshSession(ctx, true); err != nil {
			c.wifLog.Error("pre-emptive session refresh failed", "error", err)
			return
		}
		if c.sessionToken() != before {
			c.restartStream()
		}
	})
}

// rejectedSession reports whether a 401 answered a request that carried the current
// session, and if so drops that session so the next request renews it. A second
// rejection within a minute is not retried: the workload itself is refused.
func (c *Client) rejectedSession(req *http.Request) bool {
	if c.wif == nil {
		return false
	}
	sent := req.Header.Get(headerAuth)
	now := c.clock()
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.session == nil || sent != bearerPrefix+c.session.token {
		return false
	}
	if !c.lastRejection.IsZero() && now.Sub(c.lastRejection) < time.Minute {
		return false
	}
	c.lastRejection = now
	c.session = nil
	return true
}
