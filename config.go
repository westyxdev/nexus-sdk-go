package nexus

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// resolvedConfig holds the validated, defaulted form of the fields NewClient has to
// check before it can build anything.
type resolvedConfig struct {
	base        string // the endpoint without a trailing slash
	url         *url.URL
	ttl         time.Duration
	schedule    []time.Duration
	idleTimeout time.Duration
	proxyURL    *url.URL
	caCertFile  string
}

// resolveEndpoint takes the endpoint from the field, else from ServiceEndpointEnv,
// and validates it. Errors name the source the value came from and show at most its
// scheme, host and path: a userinfo, a query or a fragment can carry a credential,
// and a value that does not parse is not shown at all.
func resolveEndpoint(field string) (string, *url.URL, error) {
	base, source := strings.TrimSpace(field), "BaseURL"
	if base == "" {
		base, source = strings.TrimSpace(os.Getenv(ServiceEndpointEnv)), ServiceEndpointEnv
	}
	if base == "" {
		return "", nil, fmt.Errorf("nexus: BaseURL is required - set Config.BaseURL or %s", ServiceEndpointEnv)
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", nil, fmt.Errorf("nexus: invalid %s: it does not parse as a URL", source)
	}
	switch {
	case u.User != nil:
		return "", nil, fmt.Errorf("nexus: invalid %s %q: credentials in the URL are not allowed - pass the API key as Config.APIKey", source, redactedEndpoint(u))
	case u.RawQuery != "" || u.ForceQuery:
		return "", nil, fmt.Errorf("nexus: invalid %s %q: a query string is not allowed", source, redactedEndpoint(u))
	case u.Fragment != "" || strings.Contains(base, "#"):
		return "", nil, fmt.Errorf("nexus: invalid %s %q: a fragment is not allowed", source, redactedEndpoint(u))
	case u.Opaque != "" || u.Host == "":
		return "", nil, fmt.Errorf("nexus: invalid %s %q: no host", source, redactedEndpoint(u))
	}
	// Credentials (API key, OIDC token, session JWT) travel on every request, so a
	// plaintext base URL is never acceptable outside local development.
	switch scheme := strings.ToLower(u.Scheme); {
	case scheme == "https":
	case scheme == "http" && isLoopbackHost(u.Hostname()):
	case scheme == "http":
		return "", nil, fmt.Errorf("nexus: %s must use https (got %q) - plain http is allowed only for localhost/loopback", source, redactedEndpoint(u))
	default:
		return "", nil, fmt.Errorf("nexus: %s must use https (got the %q scheme)", source, u.Scheme)
	}
	return strings.TrimRight(base, "/"), u, nil
}

// redactedEndpoint renders scheme, host and path only - never userinfo, query or
// fragment.
func redactedEndpoint(u *url.URL) string {
	if u == nil {
		return ""
	}
	safe := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return safe.String()
}

// redactedEndpointString parses and redacts a raw endpoint, returning a fixed
// placeholder for one that does not parse.
func redactedEndpointString(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "(unparseable)"
	}
	return redactedEndpoint(u)
}

// errMalformedAPIKey is what a key that cannot be sent as a header value reports.
// It never carries the key.
var errMalformedAPIKey = errors.New("nexus: APIKey is malformed - it must be the key exactly as issued, with no whitespace or control characters")

// validateAPIKey refuses a key that cannot be meant: one that is blank, or carries a
// byte outside visible ASCII. Such a key would either be rejected by net/http at
// send time or, worse, be sent and fail authentication, which counts against the
// backend's brute-force guard.
func validateAPIKey(key string) error {
	if strings.TrimSpace(key) == "" {
		return errMalformedAPIKey
	}
	for i := 0; i < len(key); i++ {
		if b := key[i]; b < 0x21 || b > 0x7e {
			return errMalformedAPIKey
		}
	}
	return nil
}

// resolveConfig validates a Config and fills in defaults.
//
// Every error names the offending value where that value is safe to show: the
// point of validating here rather than coercing at the point of use is that a
// mistake is reported where it was written.
func resolveConfig(cfg Config) (resolvedConfig, error) {
	var out resolvedConfig

	var err error
	if out.base, out.url, err = resolveEndpoint(cfg.BaseURL); err != nil {
		return out, err
	}
	wifEnabled := cfg.WIF != nil && cfg.WIF.Enabled
	if cfg.APIKey == "" && !wifEnabled {
		return out, fmt.Errorf("nexus: APIKey or WIFConfig{Enabled:true} is required")
	}
	if cfg.APIKey != "" {
		if err := validateAPIKey(cfg.APIKey); err != nil {
			return out, err
		}
	}
	if cfg.WIF != nil && cfg.WIF.Provider != "" && !cfg.WIF.Provider.Valid() {
		return out, fmt.Errorf("nexus: unknown WIF provider %q - use one of %q, %q, %q, %q, %q, %q or %q (the default)",
			cfg.WIF.Provider,
			WIFProviderKubernetes, WIFProviderAWS, WIFProviderAWSIAM, WIFProviderGCP,
			WIFProviderAzure, WIFProviderDeveloper, WIFProviderAuto)
	}

	if out.ttl, err = resolveTTL(cfg.TTL); err != nil {
		return out, err
	}

	out.schedule = cfg.testPollingSchedule
	if out.schedule == nil {
		if out.schedule, err = resolvePollingSchedule(cfg.SSEReconnectCooldown); err != nil {
			return out, err
		}
	}

	out.idleTimeout = resolveStreamIdleTimeout(cfg.StreamIdleTimeout)
	if out.proxyURL, out.caCertFile, err = resolveClosedNetwork(cfg, out.url); err != nil {
		return out, err
	}
	return out, nil
}

// resolveClosedNetwork applies per-field ADR 0010 precedence (explicit Config >
// environment variable > default) for proxy and custom Root CA settings.
func resolveClosedNetwork(cfg Config, endpointURL *url.URL) (*url.URL, string, error) {
	proxyPort, err := resolveProxyPort(cfg.ProxyPort)
	if err != nil {
		return nil, "", err
	}

	closedNetwork, err := resolveClosedNetworkBool(cfg.ClosedNetwork)
	if err != nil {
		return nil, "", err
	}

	explicitProxy := strings.TrimSpace(cfg.ProxyURL)
	if explicitProxy != "" && cfg.ClosedNetwork != nil && !*cfg.ClosedNetwork {
		return nil, "", fmt.Errorf("nexus: conflicting configuration - Config.ProxyURL cannot be set when Config.ClosedNetwork is false")
	}

	caCertFile := strings.TrimSpace(cfg.CACertFile)
	if caCertFile == "" {
		caCertFile = strings.TrimSpace(os.Getenv(CACertEnv))
	}

	var proxyURL *url.URL
	if cfg.ClosedNetwork != nil && !*cfg.ClosedNetwork {
		// Explicit false disables proxy routing even if env vars are set.
		proxyURL = nil
	} else if explicitProxy != "" {
		proxyURL, err = parseProxyURL(explicitProxy, "ProxyURL")
		if err != nil {
			return nil, "", err
		}
	} else if envProxy := strings.TrimSpace(os.Getenv(ProxyURLEnv)); envProxy != "" {
		proxyURL, err = parseProxyURL(envProxy, ProxyURLEnv)
		if err != nil {
			return nil, "", err
		}
	} else if closedNetwork {
		proxyURL = &url.URL{
			Scheme: "http",
			Host:   net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort)),
		}
	}

	if proxyURL != nil && !strings.EqualFold(endpointURL.Scheme, "https") {
		return nil, "", fmt.Errorf("nexus: BaseURL must use https when closed-network proxy mode is active (got %q)", redactedEndpoint(endpointURL))
	}

	if cfg.HTTPClient != nil && (proxyURL != nil || caCertFile != "") {
		return nil, "", errors.New("nexus: Config.HTTPClient cannot be combined with an active closed-network proxy or custom CA certificate")
	}

	return proxyURL, caCertFile, nil
}

func resolveProxyPort(explicit *int) (int, error) {
	if explicit != nil {
		if *explicit < 1 || *explicit > 65535 {
			return 0, fmt.Errorf("nexus: ProxyPort must be between 1 and 65535 (got %d)", *explicit)
		}
		return *explicit, nil
	}
	raw := strings.TrimSpace(os.Getenv(ProxyPortEnv))
	if raw == "" {
		return DefaultProxyPort, nil
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("nexus: %s must be an integer between 1 and 65535", ProxyPortEnv)
	}
	return port, nil
}

func resolveClosedNetworkBool(explicit *bool) (bool, error) {
	if explicit != nil {
		return *explicit, nil
	}
	raw := strings.TrimSpace(os.Getenv(ClosedNetworkEnv))
	if raw == "" {
		return false, nil
	}
	val, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("nexus: %s must be a boolean (true/false/1/0)", ClosedNetworkEnv)
	}
	return val, nil
}

func parseProxyURL(raw, source string) (*url.URL, error) {
	if strings.Contains(raw, "@") {
		return nil, fmt.Errorf("nexus: invalid %s: userinfo credentials are not allowed in proxy URLs", source)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("nexus: invalid %s: it does not parse as a URL", source)
	}
	switch {
	case u.User != nil:
		return nil, fmt.Errorf("nexus: invalid %s: userinfo credentials are not allowed in proxy URLs", source)
	case u.RawQuery != "" || u.ForceQuery:
		return nil, fmt.Errorf("nexus: invalid %s %q: a query string is not allowed", source, redactedProxyOrigin(u))
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return nil, fmt.Errorf("nexus: invalid %s %q: a fragment is not allowed", source, redactedProxyOrigin(u))
	case u.Opaque != "" || u.Host == "" || u.Hostname() == "":
		return nil, fmt.Errorf("nexus: invalid %s: a host is required", source)
	case !strings.EqualFold(u.Scheme, "http"):
		return nil, fmt.Errorf("nexus: invalid %s: only http:// proxy URLs are supported", source)
	case u.Path != "" && u.Path != "/":
		return nil, fmt.Errorf("nexus: invalid %s %q: a path is not allowed", source, redactedProxyOrigin(u))
	}
	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("nexus: invalid %s %q: port must be between 1 and 65535", source, redactedProxyOrigin(u))
		}
	}
	u.Path = ""
	u.RawPath = ""
	return u, nil
}

// redactedProxyOrigin renders scheme and host only (never userinfo, path, query,
// or fragment) so a rejected proxy URL cannot leak credentials placed in a path.
func redactedProxyOrigin(u *url.URL) string {
	if u == nil {
		return ""
	}
	safe := url.URL{Scheme: u.Scheme, Host: u.Host}
	return safe.String()
}

// resolveTTL applies the TTL default and rejects a value that cannot be meant.
func resolveTTL(ttl time.Duration) (time.Duration, error) {
	switch {
	case ttl == 0:
		return defaultTTL, nil
	case ttl < 0:
		return 0, fmt.Errorf("nexus: TTL must not be negative (got %s); use 0 for the %s default", ttl, defaultTTL)
	case ttl < minTTL:
		return 0, fmt.Errorf("nexus: TTL %s is below the %s minimum - a bare number is nanoseconds, so TTL: 60 means 60ns; write 60*time.Second", ttl, minTTL)
	}
	return ttl, nil
}

// resolveStreamIdleTimeout maps the configured value to the effective one: zero selects
// the default, and any negative value disables the check (reported as zero internally).
func resolveStreamIdleTimeout(d time.Duration) time.Duration {
	switch {
	case d == 0:
		return defaultStreamIdleTimeout
	case d < 0:
		return 0
	}
	return d
}

// isLoopbackHost reports whether host names the local machine - the only case
// where a plain-http BaseURL is tolerated (local development and tests).
func isLoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
