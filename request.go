package nexus

import (
	"context"
	"io"
	"net/http"
)

// headerSDK names the SDK and its release on every request to Nexus.
const headerSDK = "X-Nexus-SDK"

// sdkHeaderValue is "go/<Version>".
const sdkHeaderValue = "go/" + Version

// newRequest builds a request to Nexus: the Host header the backend's Double-Gate
// check reads from the slug-bearing base URL, and X-Nexus-SDK. Authentication is
// added separately by applyAuth, because the token exchange carries none.
// Metadata services are not Nexus and never go through here.
func (c *Client) newRequest(ctx context.Context, method, url string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, err
	}
	req.Host = c.host
	req.Header.Set(headerSDK, sdkHeaderValue)
	return req, nil
}
