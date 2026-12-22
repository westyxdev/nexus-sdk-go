package nexus

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

const maxCACertBytes = 4 << 20

type transportOptions struct {
	ProxyURL *url.URL
	RootCAs  *x509.CertPool
}

// newTransport returns an SDK-owned transport isolated from http.DefaultTransport.
// When opts.ProxyURL is nil it keeps http.ProxyFromEnvironment so callers like
// Entra token exchange retain ambient corporate proxies without inheriting Nexus settings.
func newTransport(opts transportOptions) *http.Transport {
	proxy := http.ProxyFromEnvironment
	if opts.ProxyURL != nil {
		proxy = http.ProxyURL(opts.ProxyURL)
	}
	t := &http.Transport{
		Proxy:                 proxy,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if opts.RootCAs != nil {
		t.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    opts.RootCAs,
		}
	}
	return t
}

// newStreamTransport returns the transport for the SDK's SSE client. It adds a
// ResponseHeaderTimeout so a connect that stalls before response headers fails.
func newStreamTransport(opts transportOptions) *http.Transport {
	t := newTransport(opts)
	t.MaxIdleConns = 2
	t.MaxIdleConnsPerHost = 1
	t.ResponseHeaderTimeout = 30 * time.Second
	return t
}

// loadRootCAs loads the system root pool and appends PEM certificates from
// caCertFile. It falls back to an empty pool when the host has no system store.
func loadRootCAs(caCertFile string) (*x509.CertPool, error) {
	if caCertFile == "" {
		return nil, nil
	}
	// Reuse readTokenFile to enforce O_NONBLOCK, regular-file check, and a size bound.
	pemText, err := readTokenFile(caCertFile, maxCACertBytes)
	if err != nil {
		return nil, fmt.Errorf("nexus: reading CA certificate file %q: %w", caCertFile, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(pemText)) {
		return nil, fmt.Errorf("nexus: CA certificate file %q contains no valid PEM certificates", caCertFile)
	}
	return pool, nil
}
