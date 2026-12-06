package nexus

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ── provider token sources ───────────────────────────────────────────────────

func TestAWSTokenSource_ReadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "irsa-token")
	if err := os.WriteFile(path, []byte("aws-oidc-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(awsTokenEnv, path)

	got, err := awsTokenSource()(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "aws-oidc-token" {
		t.Fatalf("got %q", got)
	}
}

func TestAWSTokenSource_MissingEnvAndFile(t *testing.T) {
	t.Setenv(awsTokenEnv, "")
	if _, err := awsTokenSource()(context.Background()); !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("expected ErrWIFNotConfigured, got %v", err)
	}
	t.Setenv(awsTokenEnv, filepath.Join(t.TempDir(), "does-not-exist"))
	if _, err := awsTokenSource()(context.Background()); !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("expected ErrWIFNotConfigured for missing file, got %v", err)
	}
}

func TestAzureFederatedTokenSource_ReadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(path, []byte("azure-federated-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(azureFederatedTokenEnv, path)

	got, err := azureFederatedTokenSource()(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "azure-federated-jwt" {
		t.Fatalf("got %q", got)
	}
}

func TestGCPTokenSource_SendsMetadataHeaderAndAudience(t *testing.T) {
	var gotHeader, gotAudience string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("Metadata-Flavor")
		gotAudience = r.URL.Query().Get("audience")
		_, _ = w.Write([]byte("gcp-identity-jwt"))
	}))
	defer srv.Close()

	got, err := gcpTokenSourceAt(newMetadataClient(), srv.URL, "westyx-nexus")(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "gcp-identity-jwt" {
		t.Fatalf("got %q", got)
	}
	if gotHeader != "Google" {
		t.Fatalf("Metadata-Flavor = %q, want Google", gotHeader)
	}
	if gotAudience != "westyx-nexus" {
		t.Fatalf("audience = %q", gotAudience)
	}
}

func TestAzureTokenSource_SendsMetadataHeaderAndResource(t *testing.T) {
	var gotHeader, gotResource string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("Metadata")
		gotResource = r.URL.Query().Get("resource")
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "azure-imds-jwt"})
	}))
	defer srv.Close()

	got, err := azureTokenSourceAt(newMetadataClient(), srv.URL, "api://11111111-2222-3333-4444-555555555555")(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "azure-imds-jwt" {
		t.Fatalf("got %q", got)
	}
	if gotHeader != "true" {
		t.Fatalf("Metadata header = %q, want true", gotHeader)
	}
	if gotResource != "api://11111111-2222-3333-4444-555555555555" {
		t.Fatalf("resource = %q", gotResource)
	}
}

// ── F-1A: the Azure IMDS path refuses the generic default audience ───────────

func TestAzureExchangeSource_RejectsDefaultAudience(t *testing.T) {
	t.Setenv(azureFederatedTokenEnv, "")
	for _, audience := range []string{"", defaultWIFAudience} {
		_, err := azureExchangeSource(&WIFConfig{Enabled: true, Provider: WIFProviderAzure, Audience: audience}, newMetadataClient())
		if !errors.Is(err, ErrWIFNotConfigured) {
			t.Fatalf("audience %q: expected ErrWIFNotConfigured, got %v", audience, err)
		}
		if !strings.Contains(err.Error(), "api://") {
			t.Fatalf("error should guide towards api://<client-id>, got: %v", err)
		}
	}
}

func TestAzureExchangeSource_PrefersFederatedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "federated-token")
	if err := os.WriteFile(path, []byte("federated"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(azureFederatedTokenEnv, path)

	// No audience configured - must still resolve, because the federated
	// file path involves no SDK-side resource string.
	src, err := azureExchangeSource(&WIFConfig{Enabled: true, Provider: WIFProviderAzure}, newMetadataClient())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cred, err := src(context.Background(), ExchangeTarget{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, ok := cred.(OIDCToken); !ok || got.Token != "federated" {
		t.Fatalf("credential = %#v", cred)
	}
}

// ── resolveWIFSource dispatch ────────────────────────────────────────────────

func TestResolveWIFSource_DisabledAndCustom(t *testing.T) {
	if src, err := resolveWIFSource(context.Background(), nil, ExchangeTarget{}, t.TempDir(), nil); src != nil || err != nil {
		t.Fatalf("nil cfg: got %v %v", src, err)
	}
	if src, err := resolveWIFSource(context.Background(), &WIFConfig{Enabled: false}, ExchangeTarget{}, t.TempDir(), nil); src != nil || err != nil {
		t.Fatalf("disabled: got %v %v", src, err)
	}

	custom := func(_ context.Context) (string, error) { return "custom-token", nil }
	src, err := resolveWIFSource(context.Background(), &WIFConfig{Enabled: true, TokenSource: custom}, ExchangeTarget{}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("custom: err=%v", err)
	}
	if got := providerLabel(src); got != "custom" {
		t.Fatalf("label = %q, want custom", got)
	}
	cred, err := src.exchange(context.Background(), ExchangeTarget{})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := cred.(OIDCToken); !ok || got.Token != "custom-token" {
		t.Fatalf("credential = %#v", cred)
	}
}

func TestResolveWIFSource_UnknownProvider(t *testing.T) {
	// "okta" is an untyped string constant, so it still converts to WIFProvider
	// at the call site - the typed provider makes nothing unrepresentable, which
	// is why the resolver keeps its default arm and resolveConfig validates too.
	_, err := resolveWIFSource(context.Background(), &WIFConfig{Enabled: true, Provider: "okta"}, ExchangeTarget{}, t.TempDir(), nil)
	if !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("expected ErrWIFNotConfigured, got %v", err)
	}
}

func TestResolveWIFSource_AWSIAMPointsAtTheSubModule(t *testing.T) {
	// aws_iam is not reachable through Provider any more: it needs the AWS SDK, so
	// it lives in the wifaws module and is supplied via ExchangePayload. The error
	// has to say so, otherwise the move looks like the provider was dropped.
	_, err := resolveWIFSource(context.Background(), &WIFConfig{Enabled: true, Provider: WIFProviderAWSIAM}, ExchangeTarget{}, t.TempDir(), nil)
	if !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("expected ErrWIFNotConfigured, got %v", err)
	}
	for _, want := range []string{"wifaws", "ExchangePayload"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q so the caller knows where the provider went: %v", want, err)
		}
	}
}

func TestResolveWIFSource_ExchangePayloadWins(t *testing.T) {
	// ExchangePayload outranks both TokenSource and Provider - it is how a
	// provider that does not produce an OIDC token at all gets plugged in.
	called := false
	payload := func(_ context.Context, _ ExchangeTarget) (ExchangeCredential, error) {
		called = true
		return AWSSignedRequest{Headers: map[string]string{"Host": "sts.eu-central-1.amazonaws.com"}, Body: "Action=GetCallerIdentity&Version=2011-06-15"}, nil
	}
	src, err := resolveWIFSource(context.Background(), &WIFConfig{
		Enabled:         true,
		Provider:        WIFProviderKubernetes,
		TokenSource:     func(_ context.Context) (string, error) { return "ignored", nil },
		ExchangePayload: payload,
	}, ExchangeTarget{}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	cred, err := src.exchange(context.Background(), ExchangeTarget{})
	if err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("ExchangePayload was not used")
	}
	if _, ok := cred.(AWSSignedRequest); !ok {
		t.Fatalf("credential = %#v", cred)
	}
}

// ── auto-detect ordering: developer is always last ───────────────────────────

// TestAutoDetectWIFSource_ACloudCredentialBeatsTheDeveloperOne pins the ordering
// guarantee every SDK shares: a real workload credential must win over a
// developer's laptop session.
func TestAutoDetectWIFSource_ACloudCredentialBeatsTheDeveloperOne(t *testing.T) {
	t.Setenv(developerTokenEnv, "")
	t.Setenv(azureFederatedTokenEnv, "")

	irsa := filepath.Join(t.TempDir(), "irsa-token")
	if err := os.WriteFile(irsa, []byte("aws-oidc-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(awsTokenEnv, irsa)

	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("svc", "https://host.westyx.dev", "developer-token", time.Now().Add(time.Hour)))

	src, err := autoDetectWIFSource(context.Background(), &WIFConfig{Enabled: true}, defaultWIFAudience,
		ExchangeTarget{ServerID: "host.westyx.dev"}, dir, newMetadataClient(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if src.provider != WIFProviderAWS {
		t.Fatalf("provider = %q, want %q - a real cloud credential must outrank the developer one", src.provider, WIFProviderAWS)
	}
	if src.direct != nil {
		t.Fatal("the AWS path must produce an exchange source, not a direct session")
	}
}

func mustWriteTestFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustAutoDetectOIDC(t *testing.T, cfg *WIFConfig, dir, k8sPath string) (WIFProvider, string) {
	t.Helper()
	src, err := autoDetectWIFSourceAt(context.Background(), autoDetectParams{
		cfg:      cfg,
		audience: defaultWIFAudience,
		target:   ExchangeTarget{ServerID: "host.westyx.dev"},
		devDir:   dir,
		k8sPath:  k8sPath,
		meta:     newMetadataClient(),
		log:      slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cred, err := src.exchange(context.Background(), ExchangeTarget{})
	if err != nil {
		t.Fatal(err)
	}
	oidc, ok := cred.(OIDCToken)
	if !ok {
		t.Fatalf("cred = %#v, want OIDCToken", cred)
	}
	return src.provider, oidc.Token
}

func TestAutoDetectWIFSourceAt_PrefersAWSOverAzureAndKubernetes(t *testing.T) {
	t.Setenv(developerTokenEnv, "")
	dir := t.TempDir()
	k8sPath := mustWriteTestFile(t, filepath.Join(dir, "k8s-sa-token"), "k8s-sa-jwt")
	awsPath := mustWriteTestFile(t, filepath.Join(dir, "aws-irsa-token"), "aws-irsa-jwt")
	azurePath := mustWriteTestFile(t, filepath.Join(dir, "azure-federated-token"), "azure-aks-jwt")

	t.Setenv(awsTokenEnv, awsPath)
	t.Setenv(azureFederatedTokenEnv, azurePath)

	provider, token := mustAutoDetectOIDC(t, &WIFConfig{Enabled: true}, dir, k8sPath)
	if provider != WIFProviderAWS || token != "aws-irsa-jwt" {
		t.Fatalf("got (%q, %q), want (%q, %q)", provider, token, WIFProviderAWS, "aws-irsa-jwt")
	}
}

func TestAutoDetectWIFSourceAt_PrefersAzureDirectOverKubernetes(t *testing.T) {
	t.Setenv(developerTokenEnv, "")
	dir := t.TempDir()
	k8sPath := mustWriteTestFile(t, filepath.Join(dir, "k8s-sa-token"), "k8s-sa-jwt")
	azurePath := mustWriteTestFile(t, filepath.Join(dir, "azure-federated-token"), "azure-aks-jwt")

	t.Setenv(awsTokenEnv, "")
	t.Setenv(azureFederatedTokenEnv, azurePath)
	t.Setenv(azureClientIDEnv, "")
	t.Setenv(azureTenantIDEnv, "")
	t.Setenv(azureAuthorityHostEnv, "")

	provider, token := mustAutoDetectOIDC(t, &WIFConfig{Enabled: true}, dir, k8sPath)
	if provider != WIFProviderAzure || token != "azure-aks-jwt" {
		t.Fatalf("got (%q, %q), want (%q, %q)", provider, token, WIFProviderAzure, "azure-aks-jwt")
	}
}

func TestAutoDetectWIFSourceAt_AzureEntraRoutesOverKubernetes(t *testing.T) {
	t.Setenv(developerTokenEnv, "")
	dir := t.TempDir()
	k8sPath := mustWriteTestFile(t, filepath.Join(dir, "k8s-sa-token"), "k8s-sa-jwt")
	azurePath := mustWriteTestFile(t, filepath.Join(dir, "azure-federated-token"), "azure-aks-jwt")

	t.Setenv(awsTokenEnv, "")
	t.Setenv(azureFederatedTokenEnv, azurePath)
	t.Setenv(azureClientIDEnv, "")
	t.Setenv(azureTenantIDEnv, "tenant-1")
	t.Setenv(azureAuthorityHostEnv, "https://login.microsoftonline.com")

	_, err := autoDetectWIFSourceAt(context.Background(), autoDetectParams{
		cfg:      &WIFConfig{Enabled: true, Audience: "api://app-1"},
		audience: defaultWIFAudience,
		target:   ExchangeTarget{ServerID: "host.westyx.dev"},
		devDir:   dir,
		k8sPath:  k8sPath,
		meta:     newMetadataClient(),
		log:      slog.New(slog.DiscardHandler),
	})
	if !errors.Is(err, ErrWIFNotConfigured) || !strings.Contains(err.Error(), azureClientIDEnv) {
		t.Fatalf("expected Entra exchange validation error naming %s, got %v", azureClientIDEnv, err)
	}

	t.Setenv(azureClientIDEnv, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	t.Setenv(azureTenantIDEnv, "11111111-2222-3333-4444-555555555555")
	t.Setenv(azureAuthorityHostEnv, "https://login.microsoftonline.com")
	src, err := autoDetectWIFSourceAt(context.Background(), autoDetectParams{
		cfg:      &WIFConfig{Enabled: true, Audience: "api://app-1"},
		audience: defaultWIFAudience,
		target:   ExchangeTarget{ServerID: "host.westyx.dev"},
		devDir:   dir,
		k8sPath:  k8sPath,
		meta:     newMetadataClient(),
		log:      slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if src.provider != WIFProviderAzure || src.exchange == nil {
		t.Fatalf("got provider=%q exchange=%v, want azure exchange", src.provider, src.exchange != nil)
	}
}

func TestAutoDetectWIFSourceAt_FallsBackToKubernetesWhenEnvFilesMissing(t *testing.T) {
	t.Setenv(developerTokenEnv, "")
	dir := t.TempDir()
	k8sPath := mustWriteTestFile(t, filepath.Join(dir, "k8s-sa-token"), "k8s-sa-jwt")
	t.Setenv(awsTokenEnv, filepath.Join(dir, "missing-aws"))
	t.Setenv(azureFederatedTokenEnv, filepath.Join(dir, "missing-azure"))

	provider, token := mustAutoDetectOIDC(t, &WIFConfig{Enabled: true}, dir, k8sPath)
	if provider != WIFProviderKubernetes || token != "k8s-sa-jwt" {
		t.Fatalf("got (%q, %q), want (%q, %q)", provider, token, WIFProviderKubernetes, "k8s-sa-jwt")
	}
}

func TestAutoDetectWIFSource_FallsThroughToTheDeveloperCredential(t *testing.T) {
	skipIfCloudMetadataAnswers(t)
	t.Setenv(developerTokenEnv, "")
	t.Setenv(awsTokenEnv, "")
	t.Setenv(azureFederatedTokenEnv, "")

	dir := t.TempDir()
	writeDevCredentials(t, dir, credentialsJSON("svc", "https://host.westyx.dev", "developer-token", time.Now().Add(time.Hour)))

	src, err := autoDetectWIFSource(context.Background(), &WIFConfig{Enabled: true}, defaultWIFAudience,
		ExchangeTarget{ServerID: "host.westyx.dev"}, dir, newMetadataClient(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if src.provider != WIFProviderDeveloper {
		t.Fatalf("provider = %q, want %q", src.provider, WIFProviderDeveloper)
	}
	if src.exchange != nil {
		t.Fatal("the developer path must produce a direct session, not an exchange source")
	}
	s, err := src.direct(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.token != "developer-token" {
		t.Fatalf("token = %q", s.token)
	}
}

func TestResolveWIFSource_DeveloperWithoutACredentialSaysHowToCreateOne(t *testing.T) {
	t.Setenv(developerTokenEnv, "")

	_, err := resolveWIFSource(context.Background(), &WIFConfig{Enabled: true, Provider: WIFProviderDeveloper},
		ExchangeTarget{ServerID: "host.westyx.dev"}, t.TempDir(), nil)
	if !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("expected ErrWIFNotConfigured, got %v", err)
	}
	for _, want := range []string{"westyx dev setup", developerTokenEnv, "host.westyx.dev"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error must mention %q, got: %v", want, err)
		}
	}
}

// TestResolveWIFSource_TokenSourceCannotServeAWSIAM covers the one override
// combination whose two halves disagree about the kind of credential: a token
// source yields a bearer token, and aws_iam authenticates with a signed STS
// request. Accepted, it would send an OIDC body while reporting aws_iam.
func TestResolveWIFSource_TokenSourceCannotServeAWSIAM(t *testing.T) {
	_, err := resolveWIFSource(context.Background(), &WIFConfig{
		Enabled:     true,
		Provider:    WIFProviderAWSIAM,
		TokenSource: func(_ context.Context) (string, error) { return "an-oidc-bearer-token", nil },
	}, ExchangeTarget{ServerID: "host.westyx.dev"}, t.TempDir(), nil)
	if !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("expected ErrWIFNotConfigured, got %v", err)
	}
	for _, want := range []string{"wifaws", "ExchangePayload", "TokenSource"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error must mention %q, got: %v", want, err)
		}
	}

	// ExchangePayload with the same provider is the intended pairing and stays
	// accepted: that is how wifaws supplies the credential.
	src, err := resolveWIFSource(context.Background(), &WIFConfig{
		Enabled:  true,
		Provider: WIFProviderAWSIAM,
		ExchangePayload: func(_ context.Context, _ ExchangeTarget) (ExchangeCredential, error) {
			return OIDCToken{Token: "t"}, nil
		},
	}, ExchangeTarget{ServerID: "host.westyx.dev"}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("aws_iam with ExchangePayload must stay accepted: %v", err)
	}
	if providerLabel(src) != "aws_iam" {
		t.Fatalf("label = %q", providerLabel(src))
	}
}

// ── the wif= label reports the provider the caller named ─────────────────────

func TestProviderLabel_NamedOverrideKeepsItsProvider(t *testing.T) {
	called := false
	payload := func(_ context.Context, _ ExchangeTarget) (ExchangeCredential, error) {
		called = true
		return AWSSignedRequest{Headers: map[string]string{"Host": "sts.eu-central-1.amazonaws.com"}, Body: "Action=GetCallerIdentity&Version=2011-06-15"}, nil
	}

	// An override that names its provider is labelled with it. The payload branch
	// runs before the provider switch, so the "aws_iam lives in wifaws" error must
	// not fire here.
	src, err := resolveWIFSource(context.Background(), &WIFConfig{
		Enabled:         true,
		Provider:        WIFProviderAWSIAM,
		ExchangePayload: payload,
	}, ExchangeTarget{}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := providerLabel(src); got != "aws_iam" {
		t.Fatalf("label = %q, want aws_iam", got)
	}
	if _, err := src.exchange(context.Background(), ExchangeTarget{}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("the supplied ExchangePayload was not the branch that ran")
	}

	// No provider named, and "auto" - nothing was auto-detected on an override
	// path, so both report as custom rather than as a provider.
	for name, cfg := range map[string]*WIFConfig{
		"unset": {Enabled: true, ExchangePayload: payload},
		"auto":  {Enabled: true, Provider: WIFProviderAuto, TokenSource: func(_ context.Context) (string, error) { return "t", nil }},
	} {
		src, err := resolveWIFSource(context.Background(), cfg, ExchangeTarget{}, t.TempDir(), nil)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if got := providerLabel(src); got != "custom" {
			t.Errorf("%s: label = %q, want custom", name, got)
		}
	}

	if got := providerLabel(nil); got != "off" {
		t.Errorf("providerLabel(nil) = %q, want off", got)
	}
}

// TestTokenExchangeResponse_DecodesAnUnknownProvider is the regression test for
// the deliberate absence of a validating UnmarshalText on WIFProvider: the field
// is populated by the server, so a provider the backend adds later must still
// decode - otherwise the session token in the same body would be discarded.
func TestTokenExchangeResponse_DecodesAnUnknownProvider(t *testing.T) {
	var tr tokenExchangeResponse
	if err := json.Unmarshal([]byte(`{"session_token":"t","expires_in":60,"wif_provider":"a_provider_from_the_future"}`), &tr); err != nil {
		t.Fatalf("an unknown provider must not fail the whole decode: %v", err)
	}
	if tr.WIFProvider != WIFProvider("a_provider_from_the_future") {
		t.Fatalf("wif_provider = %q", tr.WIFProvider)
	}
	if tr.SessionToken != "t" {
		t.Fatalf("session_token = %q", tr.SessionToken)
	}
}

// ── BaseURL https enforcement ────────────────────────────────────────────────

func TestNewClient_RejectsPlainHTTP(t *testing.T) {
	_, err := NewClient(context.Background(), Config{
		BaseURL: "http://svc.example.com",
		APIKey:  "wxs_x",
	})
	if err == nil || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("expected https-enforcement error, got %v", err)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost":       true,
		"127.0.0.1":       true,
		"::1":             true,
		"svc.example.com": false,
		"10.0.0.5":        false,
		"169.254.169.254": false,
	} {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// The exchange body is written by the SDK; the backend expects exactly these shapes.
func TestExchangeCredential_WireBodies(t *testing.T) {
	tests := []struct {
		name string
		cred ExchangeCredential
		want string
	}{
		{"oidc", OIDCToken{Token: "tok"}, `{"oidc_token":"tok"}`},
		{"aws_iam", AWSSignedRequest{Headers: map[string]string{"Host": "sts.eu-central-1.amazonaws.com"}, Body: "Action=GetCallerIdentity"},
			`{"provider":"aws_iam","aws_sts_request":{"headers":{"Host":"sts.eu-central-1.amazonaws.com"},"body":"Action=GetCallerIdentity"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request, err := tt.cred.exchangeRequest()
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Fatalf("body = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestExchangeCredential_IncompleteIsRefused(t *testing.T) {
	if _, err := (OIDCToken{Token: "  "}).exchangeRequest(); !errors.Is(err, ErrWIFNotConfigured) {
		t.Fatalf("empty token: %v", err)
	}
	if _, err := (AWSSignedRequest{Body: "x"}).exchangeRequest(); !errors.Is(err, ErrWIFTokenExchangeFailed) {
		t.Fatalf("no headers: %v", err)
	}
	if _, err := (AWSSignedRequest{Headers: map[string]string{"Host": "h"}}).exchangeRequest(); !errors.Is(err, ErrWIFTokenExchangeFailed) {
		t.Fatalf("no body: %v", err)
	}
}
