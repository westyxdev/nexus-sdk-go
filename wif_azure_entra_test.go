package nexus

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type capturedEntraRequest struct {
	method, path, contentType     string
	grantType, clientID           string
	assertionType, assertion      string
	scope                         string
}

func assertEntraRequest(t *testing.T, got capturedEntraRequest, tenantID, clientID, assertion, scope string) {
	t.Helper()
	if got.method != http.MethodPost {
		t.Errorf("method = %q, want POST", got.method)
	}
	if got.path != "/"+tenantID+"/oauth2/v2.0/token" {
		t.Errorf("path = %q, want /%s/oauth2/v2.0/token", got.path, tenantID)
	}
	if !strings.HasPrefix(got.contentType, "application/x-www-form-urlencoded") {
		t.Errorf("Content-Type = %q", got.contentType)
	}
	if got.grantType != "client_credentials" {
		t.Errorf("grant_type = %q", got.grantType)
	}
	if got.clientID != clientID {
		t.Errorf("client_id = %q", got.clientID)
	}
	if got.assertionType != entraClientAssertionType {
		t.Errorf("client_assertion_type = %q", got.assertionType)
	}
	if got.assertion != assertion {
		t.Errorf("client_assertion = %q, want %q", got.assertion, assertion)
	}
	if got.scope != scope {
		t.Errorf("scope = %q, want %q", got.scope, scope)
	}
}

func TestAzureEntraTokenExchange_HappyPathAndRotation(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(tokenFile, []byte("aks-federated-jwt-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		captured capturedEntraRequest
		calls    atomic.Int64
	)
	entraSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		captured = capturedEntraRequest{
			method:        r.Method,
			path:          r.URL.Path,
			contentType:   r.Header.Get("Content-Type"),
			grantType:     r.Form.Get("grant_type"),
			clientID:      r.Form.Get("client_id"),
			assertionType: r.Form.Get("client_assertion_type"),
			assertion:     r.Form.Get("client_assertion"),
			scope:         r.Form.Get("scope"),
		}
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_, _ = w.Write([]byte(`{"token_type":"Bearer","expires_in":3600,"access_token":"entra-v2-access-token-1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"token_type":"Bearer","expires_in":3600,"access_token":"entra-v2-access-token-2"}`))
	}))
	t.Cleanup(entraSrv.Close)

	const (
		tenantID = "11111111-2222-3333-4444-555555555555"
		clientID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
		audience = "api://99999999-8888-7777-6666-555555555555"
	)
	t.Setenv(azureFederatedTokenEnv, tokenFile)
	t.Setenv(azureClientIDEnv, clientID)
	t.Setenv(azureTenantIDEnv, tenantID)
	t.Setenv(azureAuthorityHostEnv, entraSrv.URL+"/")

	src, ownedClient, err := resolveAzureExchangeSource(
		&WIFConfig{Enabled: true, Provider: WIFProviderAzure, Audience: audience + "/"},
		newMetadataClient(),
		nil,
		true,
	)
	if err != nil {
		t.Fatalf("resolveAzureExchangeSource: %v", err)
	}
	if ownedClient == nil {
		t.Fatal("expected Entra HTTP client to be owned by wifSource")
	}
	t.Cleanup(ownedClient.CloseIdleConnections)

	cred, err := src(t.Context(), ExchangeTarget{})
	if err != nil {
		t.Fatalf("first exchange: %v", err)
	}
	if tok, ok := cred.(OIDCToken); !ok || tok.Token != "entra-v2-access-token-1" {
		t.Fatalf("credential = %#v, want OIDCToken{Token: entra-v2-access-token-1}", cred)
	}
	assertEntraRequest(t, captured, tenantID, clientID, "aks-federated-jwt-1", audience+"/.default")

	// Simulate kubelet rotating the projected token file.
	if err := os.WriteFile(tokenFile, []byte("aks-federated-jwt-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	cred, err = src(t.Context(), ExchangeTarget{})
	if err != nil {
		t.Fatalf("second exchange: %v", err)
	}
	if tok, ok := cred.(OIDCToken); !ok || tok.Token != "entra-v2-access-token-2" {
		t.Fatalf("second credential = %#v", cred)
	}
	assertEntraRequest(t, captured, tenantID, clientID, "aks-federated-jwt-2", audience+"/.default")
}

func TestAzureEntraTokenExchange_TLSProductionValidation(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(tokenFile, []byte("aks-jwt-tls"), 0o600); err != nil {
		t.Fatal(err)
	}

	entraSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"entra-tls-access-token"}`))
	}))
	t.Cleanup(entraSrv.Close)

	t.Setenv(azureFederatedTokenEnv, tokenFile)
	t.Setenv(azureClientIDEnv, "client-123")
	t.Setenv(azureTenantIDEnv, "contoso.onmicrosoft.com")
	t.Setenv(azureAuthorityHostEnv, entraSrv.URL)

	// allowLoopbackHTTP=false proves real HTTPS URLs pass production validation.
	src, _, err := resolveAzureExchangeSource(
		&WIFConfig{Enabled: true, Provider: WIFProviderAzure, Audience: "api://app-123"},
		newMetadataClient(),
		entraSrv.Client(),
		false,
	)
	if err != nil {
		t.Fatalf("resolveAzureExchangeSource with TLS server: %v", err)
	}
	cred, err := src(t.Context(), ExchangeTarget{})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if tok, ok := cred.(OIDCToken); !ok || tok.Token != "entra-tls-access-token" {
		t.Fatalf("credential = %#v", cred)
	}
}

func TestAzureEntraTokenExchange_BackwardCompatDirectPathWithoutAPIAudience(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(tokenFile, []byte("direct-aks-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(azureFederatedTokenEnv, tokenFile)
	t.Setenv(azureClientIDEnv, "")
	t.Setenv(azureTenantIDEnv, "")
	t.Setenv(azureAuthorityHostEnv, "")

	for _, audience := range []string{"", defaultWIFAudience, "https://management.azure.com"} {
		t.Run("audience="+audience, func(t *testing.T) {
			src, ownedClient, err := resolveAzureExchangeSource(
				&WIFConfig{Enabled: true, Provider: WIFProviderAzure, Audience: audience},
				newMetadataClient(),
				nil,
				false,
			)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ownedClient != nil {
				t.Fatal("direct federated file path should not allocate an Entra HTTP client")
			}
			cred, err := src(t.Context(), ExchangeTarget{})
			if err != nil {
				t.Fatalf("exchange: %v", err)
			}
			if tok, ok := cred.(OIDCToken); !ok || tok.Token != "direct-aks-jwt" {
				t.Fatalf("credential = %#v, want direct-aks-jwt", cred)
			}
		})
	}
}

func TestAzureEntraTokenExchange_MissingEnvVars(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(tokenFile, []byte("aks-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		clientID  string
		tenantID  string
		authority string
		wantEnv   string
	}{
		{"missing client id", "", "tenant-1", "https://login.microsoftonline.com/", azureClientIDEnv},
		{"missing tenant id", "client-1", "", "https://login.microsoftonline.com/", azureTenantIDEnv},
		{"missing authority host", "client-1", "tenant-1", "", azureAuthorityHostEnv},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(azureFederatedTokenEnv, tokenFile)
			t.Setenv(azureClientIDEnv, tt.clientID)
			t.Setenv(azureTenantIDEnv, tt.tenantID)
			t.Setenv(azureAuthorityHostEnv, tt.authority)

			_, _, err := resolveAzureExchangeSource(
				&WIFConfig{Enabled: true, Provider: WIFProviderAzure, Audience: "api://app-id"},
				newMetadataClient(),
				nil,
				false,
			)
			if !errors.Is(err, ErrWIFNotConfigured) {
				t.Fatalf("got %v, want ErrWIFNotConfigured", err)
			}
			if !strings.Contains(err.Error(), tt.wantEnv) {
				t.Fatalf("error %q should name missing env %q", err.Error(), tt.wantEnv)
			}
		})
	}
}

func TestAzureEntraTokenExchange_InvalidAPIAudience(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(tokenFile, []byte("aks-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(azureFederatedTokenEnv, tokenFile)
	t.Setenv(azureClientIDEnv, "client-1")
	t.Setenv(azureTenantIDEnv, "tenant-1")
	t.Setenv(azureAuthorityHostEnv, "https://login.microsoftonline.com/")

	for _, bad := range []string{"api://", "api:///", " api://x", "api://x ", "api://x y", "api://x?a=1", "api://x#frag"} {
		_, _, err := resolveAzureExchangeSource(
			&WIFConfig{Enabled: true, Provider: WIFProviderAzure, Audience: bad},
			newMetadataClient(),
			nil,
			false,
		)
		if !errors.Is(err, ErrWIFNotConfigured) {
			t.Errorf("audience %q: got %v, want ErrWIFNotConfigured", bad, err)
		}
	}
}

func TestValidateAzureAuthorityHost(t *testing.T) {
	t.Parallel()

	for _, good := range []struct {
		raw  string
		want string
	}{
		{"https://login.microsoftonline.com", "https://login.microsoftonline.com"},
		{"https://login.microsoftonline.com/", "https://login.microsoftonline.com"},
		{"https://login.microsoftonline.us:443/", "https://login.microsoftonline.us:443"},
		{"  https://login.chinacloudapi.cn/  ", "https://login.chinacloudapi.cn"},
	} {
		got, err := validateAzureAuthorityHost(good.raw, false)
		if err != nil || got != good.want {
			t.Errorf("validateAzureAuthorityHost(%q, false) = (%q, %v), want (%q, nil)", good.raw, got, err, good.want)
		}
	}

	// Production mode rejects plain HTTP even on loopback, userinfo, query, fragment, path, and unexpected schemes.
	for _, bad := range []string{
		"",
		"   ",
		"http://login.microsoftonline.com",
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"ftp://login.microsoftonline.com",
		"file:///etc/passwd",
		"https://user:supersecret@login.microsoftonline.com",
		"https://login.microsoftonline.com?token=supersecret",
		"https://login.microsoftonline.com#supersecret",
		"https://login.microsoftonline.com/evil/path",
		"https://",
		"https://:443",
		"://bad-url",
	} {
		_, err := validateAzureAuthorityHost(bad, false)
		if !errors.Is(err, ErrWIFNotConfigured) {
			t.Errorf("validateAzureAuthorityHost(%q, false) = %v, want ErrWIFNotConfigured", bad, err)
		}
		if err != nil && strings.Contains(err.Error(), "supersecret") {
			t.Errorf("error for %q leaked secret material: %v", bad, err)
		}
	}

	// Test seam allows loopback HTTP, but still refuses non-loopback HTTP.
	if got, err := validateAzureAuthorityHost("http://127.0.0.1:12345/", true); err != nil || got != "http://127.0.0.1:12345" {
		t.Fatalf("loopback test seam failed: (%q, %v)", got, err)
	}
	if _, err := validateAzureAuthorityHost("http://login.microsoftonline.com", true); !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("non-loopback http must stay rejected even with test seam: %v", err)
	}
}

func TestValidateAzureTenantIDAndClientID(t *testing.T) {
	t.Parallel()

	for _, good := range []string{"11111111-2222-3333-4444-555555555555", "contoso.onmicrosoft.com", "common"} {
		if _, err := validateAzureTenantID(good); err != nil {
			t.Errorf("validateAzureTenantID(%q) unexpected error: %v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		"   ",
		".",
		"..",
		"../other",
		"tenant/other",
		`tenant\evil`,
		"tenant%2fother",
		"tenant?a=1",
		"tenant#frag",
		"tenant id",
		".leading",
		"trailing.",
		"a..b",
		strings.Repeat("a", 256),
	} {
		if _, err := validateAzureTenantID(bad); !errors.Is(err, ErrWIFNotConfigured) {
			t.Errorf("validateAzureTenantID(%q) = %v, want ErrWIFNotConfigured", bad, err)
		}
	}

	for _, bad := range []string{"", "  ", "id with space", "id\nnewline", strings.Repeat("a", 256)} {
		if _, err := validateAzureClientID(bad); !errors.Is(err, ErrWIFNotConfigured) {
			t.Errorf("validateAzureClientID(%q) = %v, want ErrWIFNotConfigured", bad, err)
		}
	}
}

func TestAzureEntraTokenExchange_Non2xxRedactsBodyAndAssertion(t *testing.T) {
	const (
		secretAssertion = "hdr.super-secret-assertion.sig"
		secretBodyLeak  = "AADSTS70021-sensitive-echo-do-not-leak"
	)
	tokenFile := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(tokenFile, []byte(secretAssertion), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(azureFederatedTokenEnv, tokenFile)

	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusInternalServerError} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"` + secretBodyLeak + ` ` + secretAssertion + `"}`))
		}))
		t.Cleanup(srv.Close)

		src := azureEntraTokenSource(newEntraTokenClient(), srv.URL, "tenant-1", "client-1", "api://app-1")
		_, err := src(t.Context())
		if !errors.Is(err, ErrWIFTokenExchangeFailed) {
			t.Fatalf("status %d: got %v, want ErrWIFTokenExchangeFailed", status, err)
		}
		if strings.Contains(err.Error(), secretBodyLeak) || strings.Contains(err.Error(), secretAssertion) {
			t.Fatalf("status %d: error leaked sensitive body/assertion: %v", status, err)
		}
	}
}

func TestAzureEntraTokenExchange_RefusesRedirect(t *testing.T) {
	const secretAssertion = "hdr.redirect-secret.sig"
	tokenFile := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(tokenFile, []byte(secretAssertion), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(azureFederatedTokenEnv, tokenFile)

	var landed atomic.Int64
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		landed.Add(1)
		_, _ = w.Write([]byte(`{"access_token":"stolen"}`))
	}))
	t.Cleanup(elsewhere.Close)

	entra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(entra.Close)

	src := azureEntraTokenSource(newEntraTokenClient(), entra.URL, "tenant-1", "client-1", "api://app-1")
	_, err := src(t.Context())
	if !errors.Is(err, ErrWIFTokenExchangeFailed) {
		t.Fatalf("expected ErrWIFTokenExchangeFailed on redirect, got %v", err)
	}
	if landed.Load() != 0 {
		t.Fatal("Entra token client followed a redirect")
	}
	if strings.Contains(err.Error(), secretAssertion) {
		t.Fatalf("redirect error leaked client_assertion: %v", err)
	}
}

func TestAzureEntraTokenExchange_BodySizeCapAndMalformedResponses(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(tokenFile, []byte("aks-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(azureFederatedTokenEnv, tokenFile)

	tests := []struct {
		name string
		body []byte
	}{
		{"oversize body", bytes.Repeat([]byte("a"), maxMetadataBytes+1)},
		{"invalid json", []byte("not-json-at-all")},
		{"empty access_token", []byte(`{"token_type":"Bearer","access_token":""}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(tt.body) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
			}))
			t.Cleanup(srv.Close)

			src := azureEntraTokenSource(newEntraTokenClient(), srv.URL, "tenant-1", "client-1", "api://app-1")
			_, err := src(t.Context())
			if !errors.Is(err, ErrWIFTokenExchangeFailed) {
				t.Fatalf("%s: got %v, want ErrWIFTokenExchangeFailed", tt.name, err)
			}
		})
	}
}

func TestAzureEntraTokenExchange_HonoursContextCancellation(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(tokenFile, []byte("aks-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(azureFederatedTokenEnv, tokenFile)

	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	src := azureEntraTokenSource(newEntraTokenClient(), srv.URL, "tenant-1", "client-1", "api://app-1")
	_, err := src(ctx)
	if !errors.Is(err, ErrWIFTokenExchangeFailed) || !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want ErrWIFTokenExchangeFailed wrapping context.Canceled", err)
	}
}
