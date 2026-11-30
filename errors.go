package nexus

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Sentinel errors returned by the Nexus SDK.
var (
	// ErrUnauthorized is returned when the API key is invalid or the slug/key
	// combination fails the backend's Double-Gate check (HTTP 401).
	ErrUnauthorized = errors.New("nexus: unauthorized - invalid API key or endpoint mismatch")

	// ErrNotFound is returned when the requested resource or subdomain does not
	// exist on the Nexus backend (HTTP 404).
	ErrNotFound = errors.New("nexus: resource not found")

	// ErrPublicKeyRestricted is returned when a secret operation is attempted
	// with a wxp_ key. Secrets are not accessible via public keys.
	ErrPublicKeyRestricted = errors.New("nexus: secrets are not accessible with a public (wxp_) key")

	// ErrSecretNotFound is returned by GetSecret when the requested key does not
	// exist in the local cache - either it was never created, or the client holds a
	// public (wxp_) key, for which the backend sends no secrets at all.
	ErrSecretNotFound = errors.New("nexus: secret not found in cache")

	// ErrConfigNotFound is returned by GetConfigAs when the requested config key
	// does not exist in the local cache. GetConfig reports the same condition with
	// its boolean return instead.
	ErrConfigNotFound = errors.New("nexus: config not found in cache")

	// ErrSyncFailed is returned by NewClient when the initial blocking sync
	// cannot be completed. The wrapped error contains the underlying cause.
	ErrSyncFailed = errors.New("nexus: initial sync failed")

	// ErrBilling is returned when the backend answers 402 Payment Required - the
	// tenant has at least one invoice overdue by more than 14 days. The SDK keeps
	// serving the last cached snapshot, holds the background refresh to one
	// attempt every five minutes and recovers on its own once a sync succeeds;
	// BillingOverdue reports the state. Surface it so the user can be warned.
	ErrBilling = errors.New("nexus: payment required (tenant has overdue invoices)")

	// ErrWIFNotConfigured is returned when WIFConfig.Enabled is true but no
	// usable workload identity token source could be resolved. Either no
	// provider matched the running environment (k8s/aws/gcp/azure auto-detect
	// failed) or an explicit TokenSourceFunc returned an empty token.
	ErrWIFNotConfigured = errors.New("nexus: workload identity federation is not configured for this environment")

	// ErrWIFTokenExchangeFailed is returned when POST /v1/auth/token-exchange
	// returns a non-2xx response, or when the response cannot be decoded. The
	// wrapped error carries the HTTP status / decode error for diagnostics.
	ErrWIFTokenExchangeFailed = errors.New("nexus: WIF token exchange failed")

	// ErrSessionExpired is returned when the WIF session has expired, refreshing it
	// failed and there is no API key to fall back to. It wraps the refresh error.
	ErrSessionExpired = errors.New("nexus: WIF session token expired and refresh failed")

	// ErrServiceKindMismatch is returned when an operation is not allowed for
	// this service's `kind`. The most common case is GetSecret on a service
	// whose kind is "frontend" - frontends are public by design and must not
	// hold secret references.
	ErrServiceKindMismatch = errors.New("nexus: operation not allowed for this service kind")

	// ErrABAddonNotAvailable is returned by EvaluateAB when the backend
	// responds with 403 Forbidden - the project does not have the AB Testing
	// add-on enabled. Callers may use errors.Is to distinguish this from a
	// generic permission denial.
	ErrABAddonNotAvailable = errors.New("nexus: AB testing add-on is not active for this project")

	// ErrRateLimited is returned when the backend responds with 429 Too Many
	// Requests outside of the quarantine flow (i.e. a plain rate-limit on a
	// write endpoint).
	ErrRateLimited = errors.New("nexus: rate limited")

	// ErrEnvironmentDisabled matches, with errors.Is, an *APIError for 403
	// environment_disabled: the project has switched the service's environment
	// off. The cache keeps serving; the background refresh and the stream slow
	// to the billing interval and the polling schedule until it is switched on.
	ErrEnvironmentDisabled = errors.New("nexus: the service's environment is switched off for this project")

	// ErrServiceLocked matches, with errors.Is, an *APIError for 423
	// service_locked: the service is under emergency lockdown. The cache keeps
	// serving; background work holds for five minutes at a time, and explicit
	// calls are refused without a request while the hold lasts.
	ErrServiceLocked = errors.New("nexus: the service is locked down")

	// ErrTenantDeleted matches, with errors.Is, an *APIError for 410
	// tenant_deleted: the tenant was deleted and can be restored from the
	// console's Settings during its recovery window. The cache keeps serving and
	// background work holds for five minutes at a time.
	ErrTenantDeleted = errors.New("nexus: the tenant is deleted - restore it in Settings to use it again")
)

// APIError is returned for a status the SDK has no sentinel for. Reach it with
// errors.As to read the HTTP status and the server's machine-readable code.
type APIError struct {
	// Op names the call that failed, e.g. "sync" or "SetSecret".
	Op string
	// StatusCode is the HTTP status.
	StatusCode int
	// Code is the "error" field of the response body, or "" when it carried none.
	Code string
}

func (e *APIError) Error() string {
	if e.Is(ErrEnvironmentDisabled) {
		return fmt.Sprintf("nexus: %s: the service's environment is switched off for this project (HTTP 403)", e.Op)
	}
	if e.Is(ErrServiceLocked) {
		return fmt.Sprintf("nexus: %s: the service is locked down (HTTP 423)", e.Op)
	}
	if e.Is(ErrTenantDeleted) {
		return fmt.Sprintf("nexus: %s: the tenant is deleted - restore it in Settings to use it again (HTTP 410)", e.Op)
	}
	return fmt.Sprintf("nexus: %s: unexpected status %d", e.Op, e.StatusCode)
}

// Is reports whether the error matches a coded API sentinel, so errors.Is works
// on the wrapped value.
func (e *APIError) Is(target error) bool {
	if target == ErrEnvironmentDisabled {
		return e.StatusCode == http.StatusForbidden && e.Code == codeEnvironmentDisabled
	}
	if target == ErrServiceLocked {
		return e.StatusCode == http.StatusLocked && e.Code == codeServiceLocked
	}
	if target == ErrTenantDeleted {
		return e.StatusCode == http.StatusGone && e.Code == codeTenantDeleted
	}
	return false
}

// QuarantinedError is returned when the backend responds with 429 and a
// quarantine body {"error":"quarantined","reason":"...","expires_at":"..."}, and
// by every explicit call made while that quarantine lasts. ExpiresAt is the
// server's value bounded to between 5 seconds and 24 hours from receipt. The
// SDK sends nothing until then and keeps serving the cache.
type QuarantinedError struct {
	Reason    string
	ExpiresAt time.Time
}

func (e *QuarantinedError) Error() string {
	return fmt.Sprintf("nexus: service quarantined until %s (reason: %s)", e.ExpiresAt.Format(time.RFC3339), e.Reason)
}
