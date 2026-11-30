package nexus

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
)

// The three interfaces below are what decide how a Go value prints, and all
// three are needed: fmt's own rules send %#v to GoStringer rather than to
// Stringer, and a slog handler resolves LogValuer before it formats anything.
// Without them fmt reflects over unexported fields, so one %v on a client writes
// the API key and every cached secret wherever that call went.
//
// A consumer who holds a Config in an *unexported* field of their own struct is
// still outside this guarantee: fmt cannot call a method on a value it reaches
// through an unexported field, so it reflects into it. That is their struct, not
// this SDK's.

// String implements fmt.Stringer. It covers %v, %+v, %s, %q, %x and %X, and the
// Print family.
func (c Config) String() string {
	return fmt.Sprintf("nexus.Config{BaseURL:%q, TTL:%s, APIKey:%s, WIF:%s}",
		redactedEndpointString(c.BaseURL), c.TTL, presence(c.APIKey != ""), configWIFLabel(c.WIF))
}

// GoString implements fmt.GoStringer, which is what %#v uses - String does not
// apply to that verb. It returns the same text: %#v conventionally shows Go
// syntax, and a redacted value has no faithful Go syntax to show.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer, which a handler resolves before formatting.
// The standard library's own documentation gives secret redaction as the example.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalJSON implements json.Marshaler with the fields String shows, so encoding a
// Config - into a log line, a debug endpoint, an error report - never writes the
// API key or an endpoint's userinfo, query or fragment.
func (c Config) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		BaseURL string        `json:"base_url"`
		TTL     time.Duration `json:"ttl"`
		APIKey  string        `json:"api_key"`
		WIF     string        `json:"wif"`
	}{redactedEndpointString(c.BaseURL), c.TTL, presence(c.APIKey != ""), configWIFLabel(c.WIF)})
}

// String implements fmt.Stringer for a client. The receiver is a pointer because
// Client holds mutexes: a value receiver would copy them, and go vet's copylocks
// would flag the method itself. %v on a dereferenced *Client is therefore already
// a vet error at the call site, which is why there is no value-receiver twin.
func (c *Client) String() string {
	if c == nil {
		return "nexus.Client(nil)"
	}
	c.mu.RLock()
	configs, secrets, flags := len(c.snapshot.configs), len(c.snapshot.secrets), len(c.snapshot.flags)
	keyType, kind := c.effectiveKeyTypeLocked(), c.kind
	c.mu.RUnlock()

	return fmt.Sprintf(
		"nexus.Client{BaseURL:%q, KeyType:%q, Kind:%q, APIKey:%s, WIF:%s, Configs:%d, Secrets:%d, Flags:%d}",
		c.baseRoot, keyType, kind, presence(c.apiKey != ""), providerLabel(c.wif), configs, secrets, flags)
}

// GoString implements fmt.GoStringer for a client; see Config.GoString.
func (c *Client) GoString() string { return c.String() }

// LogValue implements slog.LogValuer for a client.
func (c *Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

// presence renders whether a credential is configured. Never a prefix, never a
// length, never a first character - each of those narrows a search.
func presence(set bool) string {
	if set {
		return "set"
	}
	return "unset"
}

// configWIFLabel labels a Config's WIF block. It reports what the consumer wrote,
// which is all a Config knows; providerLabel reports what a live client resolved.
func configWIFLabel(w *WIFConfig) string {
	switch {
	case w == nil || !w.Enabled:
		return "off"
	case w.Provider != "":
		return w.Provider.String()
	default:
		return "auto"
	}
}

// redacted is what a credential carrier prints in place of the credential.
const redacted = "[redacted]"

// String implements fmt.Stringer; an OIDC token is a live bearer credential.
func (t OIDCToken) String() string {
	return fmt.Sprintf("nexus.OIDCToken{Token:%s}", presenceOrRedacted(t.Token != ""))
}

// GoString implements fmt.GoStringer, which %#v uses.
func (t OIDCToken) GoString() string { return t.String() }

// LogValue implements slog.LogValuer.
func (t OIDCToken) LogValue() slog.Value { return slog.StringValue(t.String()) }

// MarshalJSON implements json.Marshaler without the token.
func (t OIDCToken) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"token": presenceOrRedacted(t.Token != "")})
}

// String implements fmt.Stringer; the signed headers carry a SigV4 signature and,
// for temporary credentials, the session token.
func (r AWSSignedRequest) String() string {
	return fmt.Sprintf("nexus.AWSSignedRequest{Headers:%d, Body:%s}", len(r.Headers), presenceOrRedacted(r.Body != ""))
}

// GoString implements fmt.GoStringer, which %#v uses.
func (r AWSSignedRequest) GoString() string { return r.String() }

// LogValue implements slog.LogValuer.
func (r AWSSignedRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON implements json.Marshaler without the headers or the body.
func (r AWSSignedRequest) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"headers": len(r.Headers), "body": presenceOrRedacted(r.Body != "")})
}

func presenceOrRedacted(set bool) string {
	if set {
		return redacted
	}
	return "unset"
}
