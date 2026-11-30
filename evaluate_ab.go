package nexus

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const evaluateABPath = "/v1/flags/evaluate-ab"

// evaluateABRequest is the JSON request body for POST /v1/flags/evaluate-ab.
//
// Attributes is always serialised (never omitted) - the backend expects the
// field to be present, even when empty. We achieve this by ensuring a non-nil
// map is encoded.
type evaluateABRequest struct {
	Keys       []string          `json:"keys"`
	UserID     string            `json:"user_id"`
	Attributes map[string]string `json:"attributes"`
}

// evaluateABResponse mirrors the backend's 200 response body.
type evaluateABResponse struct {
	Results map[string]bool `json:"results"`
}

// EvaluateAB evaluates feature flags using the AB Testing add-on against the
// supplied user context. It POSTs to /v1/flags/evaluate-ab and returns a
// map of flag-key → evaluated boolean.
//
// The AB Testing add-on must be enabled on the project. When the backend says it
// is not, EvaluateAB returns an error that wraps ErrABAddonNotAvailable so callers
// can detect the missing add-on with errors.Is; any other 403 is an *APIError.
// During a quarantine or a lockdown EvaluateAB is refused without a request.
//
// Authentication uses the same path as every other endpoint: either
// X-Nexus-API-Key or Authorization: Bearer <session> when WIF is enabled.
//
// Missing keys are returned as false by the server. EvaluateAB does not
// consult the local cache - every call performs a network request.
//
// Attribute values are strings because that is the only thing the service can
// evaluate: cohort conditions compare them with eq / neq / in over strings, and
// the endpoint accepts a string-to-string map. A number or a boolean is rejected
// with 400, so accepting one here and converting it would only decide, silently
// and locally, which textual form the comparison sees - and no such conversion is
// lossless. 9007199254740993 does not survive a float64, and a JSON null or array
// has no textual form the service would match. Format the value yourself and you
// know exactly what the cohort rule is compared against.
func (c *Client) EvaluateAB(
	ctx context.Context,
	keys []string,
	userID string,
	attributes map[string]string,
) (map[string]bool, error) {
	// Always serialise an object for "attributes" - the backend rejects null.
	if attributes == nil {
		attributes = map[string]string{}
	}
	// Same for keys - encode an empty array rather than null.
	if keys == nil {
		keys = []string{}
	}

	if c.closed.Load() {
		return nil, ErrClosed
	}
	if err := c.holds.refusesExplicit(opEvaluateAB, c.clock()); err != nil {
		return nil, err
	}

	body, err := json.Marshal(evaluateABRequest{
		Keys:       keys,
		UserID:     userID,
		Attributes: attributes,
	})
	if err != nil {
		return nil, fmt.Errorf("nexus: marshalling evaluate-ab request: %w", err)
	}

	req, err := c.newRequest(ctx, http.MethodPost, c.baseRoot+evaluateABPath, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("nexus: building evaluate-ab request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	if err := c.applyAuth(ctx, req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nexus: evaluate-ab request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, c.classifyResponse(opEvaluateAB, resp, c.clock())
	}

	var out evaluateABResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&out); err != nil {
		return nil, fmt.Errorf("nexus: decoding evaluate-ab response: %w", err)
	}
	drain(resp)
	if out.Results == nil {
		out.Results = map[string]bool{}
	}
	return out.Results, nil
}
