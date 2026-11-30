package nexus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

// WIFConfig configures Workload Identity Federation. When Enabled is true the
// SDK exchanges a workload OIDC token (read from the configured environment)
// for a Nexus session JWT at POST /v1/auth/token-exchange and uses that
// session JWT as the bearer credential on subsequent API calls.
//
// When the WIFConfig is nil or Enabled is false, the SDK falls back to the
// static API-key flow (X-Nexus-API-Key header).
//
// # Provider selection
//
// Set Provider to one of:
//
//   - "kubernetes" - read the projected service-account token from
//     /var/run/secrets/kubernetes.io/serviceaccount/token.
//   - "aws"        - read the IRSA token file at $AWS_WEB_IDENTITY_TOKEN_FILE.
//   - "aws_iam"    - lives in the github.com/westyxdev/nexus-sdk-go/wifaws
//     sub-module and is selected through ExchangePayload rather than through
//     this field; see the ExchangePayload documentation below. It signs an STS
//     GetCallerIdentity request with the workload's AWS credentials (SigV4)
//     and lets Nexus replay it, which is the path for non-EKS AWS compute
//     (ECS/Fargate, Lambda, plain EC2) that has IAM credentials but no OIDC
//     token.
//   - "gcp"        - fetch an instance identity token from
//     http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity.
//   - "azure"      - prefer the AKS Workload Identity projected token file
//     ($AZURE_FEDERATED_TOKEN_FILE) when present; otherwise fetch a
//     managed-identity token from the IMDS endpoint
//     http://169.254.169.254/metadata/identity/oauth2/token. The IMDS path
//     requires an explicit Audience (your Azure AD app registration's
//     Application ID URI, e.g. "api://<client-id>").
//   - "developer"  - use a Nexus session the Westyx CLI already obtained for
//     this machine. Ambient: there is nothing to configure, and if the CLI has
//     set this machine up for the service the SDK finds it. This provider
//     performs no token exchange at all - the CLI did it - so the session is
//     sent straight through as the bearer credential. Run
//     "westyx dev setup --service=<name>" once to create it.
//   - "auto"       - probe the environment in the order above and pick the
//     first provider that matches. This is the default when Provider is "".
//     "developer" is probed last, so a real cloud credential always wins over a
//     developer's laptop session. aws_iam is NOT auto-detected: resolvable AWS
//     credentials alone - e.g. a developer laptop with ~/.aws/credentials - are
//     too weak a signal.
//
// # TokenSource override
//
// Set TokenSource to bypass provider auto-detection entirely and supply the
// OIDC token from your own logic. This is the right hook for tests, for
// custom CI flows, or for deployment topologies the SDK doesn't natively
// recognise.
//
// # ExchangePayload override
//
// Some providers do not produce an OIDC token at all. The aws_iam provider
// sends a signed-but-unsent AWS STS request instead, so it supplies the whole
// exchange body rather than a token. Set ExchangePayload for those; it takes
// precedence over both TokenSource and Provider.
//
// aws_iam lives in its own module so that the AWS SDK for Go is not a
// dependency of every Nexus consumer:
//
//	import (
//	    nexus "github.com/westyxdev/nexus-sdk-go"
//	    "github.com/westyxdev/nexus-sdk-go/wifaws"
//	)
//
//	payload, err := wifaws.ExchangePayload(ctx, wifaws.Config{})
//	if err != nil { return err }
//
//	client, err := nexus.NewClient(ctx, nexus.Config{
//	    BaseURL: "https://blue-ocean-a5rx7.westyx.dev",
//	    WIF:     &nexus.WIFConfig{Enabled: true, ExchangePayload: payload},
//	})
type WIFConfig struct {
	// Enabled is the master switch. The zero value (false) means WIF is not
	// used and the SDK authenticates with the static API key.
	Enabled bool

	// Provider names the workload identity provider. One of "kubernetes",
	// "aws", "aws_iam", "gcp", "azure", "developer", or "auto" (default).
	// Ignored when TokenSource is set.
	Provider WIFProvider

	// TokenSource is an optional override that produces an OIDC token. When
	// set, it takes precedence over Provider - the SDK calls TokenSource on
	// every refresh and sends the returned token with surrounding whitespace
	// removed; a token that still contains whitespace, a control character or a
	// non-ASCII byte is refused with ErrWIFNotConfigured.
	TokenSource TokenSourceFunc

	// ExchangePayload is an optional override that produces the entire
	// token-exchange request body, for providers that do not authenticate with
	// an OIDC token. It takes precedence over both TokenSource and Provider.
	// The aws_iam provider is supplied this way - see the type documentation.
	ExchangePayload ExchangePayloadFunc

	// Audience is the audience claim the SDK requests from the workload
	// identity provider. Required by the GCP metadata endpoint (defaults to
	// "westyx-nexus" there). For the Azure IMDS path it MUST be your app
	// registration's Application ID URI, "api://<client-id>": anything else -
	// the generic default, a broad resource such as https://management.azure.com,
	// a value with whitespace - is refused, because IMDS would mint a token for
	// that other resource and the SDK would send it to Nexus. Kubernetes/AWS projected tokens carry the audience
	// configured in the pod spec - this field is informational there.
	Audience string
}

// TokenSourceFunc returns an OIDC token suitable for the Nexus
// /v1/auth/token-exchange call. The function may block on I/O; it is
// invoked once per session refresh, not per API call.
type TokenSourceFunc func(ctx context.Context) (string, error)

// ExchangeTarget describes the Nexus service a token exchange is being made
// for. It is passed to ExchangePayloadFunc so a payload producer is told which
// host it is producing a credential for rather than having to be configured
// with it.
//
// Fields may be added in a later release; construct it with field names.
type ExchangeTarget struct {
	// ServerID is the host of the client's BaseURL, e.g.
	// "blue-ocean-a5rx7.westyx.dev". A credential bound to it - aws_iam signs it
	// into X-Nexus-Server-ID - is valid for this one service and no other.
	ServerID string

	// BaseURL is the client's base URL with any trailing slash removed.
	BaseURL string
}

// ExchangePayloadFunc produces the credential the SDK presents to the Nexus
// POST /v1/auth/token-exchange call. It exists for credentials a TokenSourceFunc
// cannot express - the aws_iam provider presents a signed AWS STS request rather
// than a token. The SDK writes the request body from the returned value.
//
// target names the service the credential is being produced for; a producer
// that binds a credential to a host should prefer it over anything it was
// configured with.
//
// Implementations are called once per session refresh, not per API call, and
// may block on I/O. Build one with
// github.com/westyxdev/nexus-sdk-go/wifaws.ExchangePayload for aws_iam, or write
// your own returning an OIDCToken or an AWSSignedRequest.
type ExchangePayloadFunc func(ctx context.Context, target ExchangeTarget) (ExchangeCredential, error)

// ExchangeCredential is a credential the token exchange accepts. The set is
// closed: OIDCToken and AWSSignedRequest.
type ExchangeCredential interface {
	exchangeRequest() (any, error)
}

// OIDCToken is a workload OIDC token, sent as the exchange's oidc_token.
type OIDCToken struct {
	Token string
}

func (t OIDCToken) exchangeRequest() (any, error) {
	token, err := validateOIDCToken(t.Token)
	if err != nil {
		return nil, err
	}
	return tokenExchangeRequest{OIDCToken: token}, nil
}

// validateOIDCToken removes surrounding whitespace - a projected token file usually
// ends in a newline - and refuses a token that is then empty or carries any byte
// outside visible ASCII. A JWT never contains one, so neither step can change a
// valid token.
func validateOIDCToken(raw string) (string, error) {
	token := strings.TrimSpace(raw)
	if token == "" {
		return "", fmt.Errorf("%w: the OIDC token is empty", ErrWIFNotConfigured)
	}
	for i := 0; i < len(token); i++ {
		if b := token[i]; b < 0x21 || b > 0x7e {
			return "", fmt.Errorf("%w: the OIDC token contains whitespace, a control character or non-ASCII", ErrWIFNotConfigured)
		}
	}
	return token, nil
}

// AWSSignedRequest is a SigV4-signed, unsent STS GetCallerIdentity request,
// which Nexus replays to identify the caller. Headers must include Host and the
// X-Nexus-Server-ID header the request was signed with.
type AWSSignedRequest struct {
	Headers map[string]string
	Body    string
}

func (r AWSSignedRequest) exchangeRequest() (any, error) {
	if len(r.Headers) == 0 || r.Body == "" {
		return nil, fmt.Errorf("%w: AWSSignedRequest needs the signed headers and body", ErrWIFTokenExchangeFailed)
	}
	return awsExchangeRequest{
		Provider:      WIFProviderAWSIAM,
		AWSSTSRequest: awsSTSRequest(r),
	}, nil
}

// WIFProvider names a workload identity provider.
//
// The set is the closed domain the Nexus backend models with its own
// identity.Provider - the five values that appear on the wire - plus two that
// never leave the SDK: WIFProviderAuto, which asks the SDK to probe, and
// WIFProviderDeveloper, whose credential the Westyx CLI has already exchanged
// so no exchange happens at all.
type WIFProvider string

const (
	WIFProviderKubernetes WIFProvider = "kubernetes"
	WIFProviderAWS        WIFProvider = "aws"
	WIFProviderAWSIAM     WIFProvider = "aws_iam"
	WIFProviderGCP        WIFProvider = "gcp"
	WIFProviderAzure      WIFProvider = "azure"

	// WIFProviderDeveloper reads a session the Westyx CLI already obtained for
	// this machine. It is never sent to the server: there is nothing to exchange.
	WIFProviderDeveloper WIFProvider = "developer"

	// WIFProviderAuto probes the environment. It is never sent to the server.
	WIFProviderAuto WIFProvider = "auto"
)

// String returns the provider's wire name.
func (p WIFProvider) String() string { return string(p) }

// Valid reports whether p is a provider this SDK accepts in WIFConfig.Provider.
// The empty value means "unset" and is normalised to WIFProviderAuto before
// this is consulted.
//
// Named Valid rather than IsValid to match identity.Provider.Valid in the Nexus
// backend, which models the same domain; the parity is the point.
func (p WIFProvider) Valid() bool {
	switch p {
	case WIFProviderKubernetes, WIFProviderAWS, WIFProviderAWSIAM,
		WIFProviderGCP, WIFProviderAzure, WIFProviderDeveloper, WIFProviderAuto:
		return true
	default:
		return false
	}
}

const (
	defaultWIFAudience = "westyx-nexus"
	tokenExchangePath  = "/v1/auth/token-exchange" //nolint:gosec // G101: an endpoint path, not a credential

	k8sTokenPath           = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // G101: the kubelet projection path, not a credential
	awsTokenEnv            = "AWS_WEB_IDENTITY_TOKEN_FILE"                         //nolint:gosec // G101: an environment variable name, not a credential
	azureFederatedTokenEnv = "AZURE_FEDERATED_TOKEN_FILE"

	gcpIMDSURL        = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
	gcpProbeURL       = "http://metadata.google.internal/computeMetadata/v1/"
	azureIMDSURL      = "http://169.254.169.254/metadata/identity/oauth2/token"
	azureProbeURL     = "http://169.254.169.254/metadata/instance?api-version=2018-02-01"
	imdsTimeout       = 2 * time.Second
	maxTokenFileBytes = 64 << 10
	maxMetadataBytes  = 64 << 10
)

// wifSource is the resolved WIF credential path for a client. Exactly one of
// exchange and direct is non-nil: a provider either produces a payload the SDK
// exchanges at /v1/auth/token-exchange, or hands over a Nexus session that has
// already been issued and needs no exchange.
type wifSource struct {
	provider WIFProvider
	exchange ExchangePayloadFunc
	direct   directSessionFunc
	// meta is the metadata client the source's probes and token fetches used, or
	// nil; Close releases its idle connections.
	meta *http.Client
}

// directSessionFunc yields an already-issued Nexus session. It is re-invoked on
// every refresh, so a credential replaced on disk is picked up without a
// restart.
type directSessionFunc func(ctx context.Context) (*session, error)

// oidcPayload adapts a TokenSourceFunc into an ExchangePayloadFunc. The OIDC
// credential carries no host binding, so the exchange target is unused here.
func oidcPayload(src TokenSourceFunc) ExchangePayloadFunc {
	return func(ctx context.Context, _ ExchangeTarget) (ExchangeCredential, error) {
		token, err := src(ctx)
		if err != nil {
			return nil, err
		}
		return OIDCToken{Token: token}, nil
	}
}

// resolveWIFSource returns the credential path for the configured WIFConfig, or
// nil when WIF is off. WIFConfig.ExchangePayload wins if set, then
// WIFConfig.TokenSource; otherwise the provider is taken from
// WIFConfig.Provider, auto-detected when it is "" or "auto".
//
// target names the service the credential is for: the developer provider
// matches it against the CLI's credentials file, and it is handed to every
// ExchangePayloadFunc on refresh.
//
// devDir overrides the OS config directory the developer provider reads; ""
// means the real one. Called once at construction; the returned source is
// reused for every session refresh.
func resolveWIFSource(ctx context.Context, cfg *WIFConfig, target ExchangeTarget, devDir string, log *slog.Logger) (*wifSource, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, nil
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if cfg.ExchangePayload != nil {
		return &wifSource{provider: namedProvider(cfg.Provider), exchange: cfg.ExchangePayload}, nil
	}
	if cfg.TokenSource != nil {
		// aws_iam authenticates with a signed STS request, not a bearer token, so
		// a token source cannot serve it. Accepting the pair would send an OIDC
		// body while reporting aws_iam.
		if cfg.Provider == WIFProviderAWSIAM {
			return nil, fmt.Errorf("%w: %q cannot be combined with WIFConfig.TokenSource - it authenticates with a signed STS request rather than a bearer token; build the credential with wifaws.ExchangePayload(ctx, wifaws.Config{}) and pass it as WIFConfig.ExchangePayload, or drop Provider to use the token source",
				ErrWIFNotConfigured, WIFProviderAWSIAM)
		}
		return &wifSource{provider: namedProvider(cfg.Provider), exchange: oidcPayload(cfg.TokenSource)}, nil
	}

	audience := cfg.Audience
	if audience == "" {
		audience = defaultWIFAudience
	}

	provider := cfg.Provider
	if provider == "" {
		provider = WIFProviderAuto
	}

	meta := newMetadataClient()
	switch provider {
	case WIFProviderKubernetes:
		return &wifSource{provider: WIFProviderKubernetes, exchange: oidcPayload(k8sTokenSource())}, nil
	case WIFProviderAWS:
		return &wifSource{provider: WIFProviderAWS, exchange: oidcPayload(awsTokenSource())}, nil
	case WIFProviderAWSIAM:
		// aws_iam needs the AWS SDK for Go to SigV4-sign an STS request, so it
		// ships as its own module and no Nexus consumer pays for the AWS SDK
		// unless they use it. It is selected through ExchangePayload.
		return nil, fmt.Errorf("%w: the %q provider lives in the github.com/westyxdev/nexus-sdk-go/wifaws module - build it with wifaws.ExchangePayload(ctx, wifaws.Config{}) and pass the result as WIFConfig.ExchangePayload instead of setting Provider",
			ErrWIFNotConfigured, WIFProviderAWSIAM)
	case WIFProviderGCP:
		return &wifSource{provider: WIFProviderGCP, exchange: oidcPayload(gcpTokenSourceAt(meta, gcpIMDSURL, audience)), meta: meta}, nil
	case WIFProviderAzure:
		src, err := azureExchangeSource(cfg, meta)
		if err != nil {
			return nil, err
		}
		return &wifSource{provider: WIFProviderAzure, exchange: src, meta: meta}, nil
	case WIFProviderDeveloper:
		direct, err := developerSourceFor(devDir, target)
		if errors.Is(err, errNoDeveloperCredential) {
			return nil, fmt.Errorf("%w: no developer credential for %s on this machine - run 'westyx dev setup --service=<name>', or set %s",
				ErrWIFNotConfigured, target.ServerID, developerTokenEnv)
		}
		if err != nil {
			return nil, err
		}
		return &wifSource{provider: WIFProviderDeveloper, direct: direct}, nil
	case WIFProviderAuto:
		return autoDetectWIFSource(ctx, cfg, audience, target, devDir, meta, log)
	default:
		return nil, fmt.Errorf("%w: unknown provider %q", ErrWIFNotConfigured, provider)
	}
}

// namedProvider reports the provider a caller-supplied override should be
// labelled with. "" and "auto" both mean the caller did not name one - and
// nothing was auto-detected on an override path - so both report as unnamed.
func namedProvider(p WIFProvider) WIFProvider {
	if p == WIFProviderAuto {
		return ""
	}
	return p
}

// autoDetectWIFSource probes the environment and picks the first provider whose
// credential material is actually present:
//
//  1. Kubernetes projected service-account token file
//  2. AWS IRSA web-identity token file ($AWS_WEB_IDENTITY_TOKEN_FILE - the
//     file must exist, a stale env var alone does not select AWS)
//  3. Azure Workload Identity projected token file ($AZURE_FEDERATED_TOKEN_FILE)
//  4. GCE metadata server (live probe)
//  5. Azure IMDS (live probe; requires an explicit api://<client-id> Audience)
//  6. Developer credential ($WESTYX_DEV_TOKEN or the Westyx CLI's credentials
//     file) - always last
//
// aws_iam is deliberately NOT auto-detected: resolvable AWS credentials alone
// (e.g. a developer laptop with ~/.aws/credentials) are too weak a signal.
// Select Provider: "aws_iam" explicitly.
func autoDetectWIFSource(ctx context.Context, cfg *WIFConfig, audience string, target ExchangeTarget, devDir string, meta *http.Client, log *slog.Logger) (*wifSource, error) {
	if _, err := os.Stat(k8sTokenPath); err == nil {
		return &wifSource{provider: WIFProviderKubernetes, exchange: oidcPayload(k8sTokenSource())}, nil
	}
	// G703/G304 below: the path comes from the platform's own projection variable.
	// Reading exactly that file is what the provider is for, and the workload can
	// already read anything its own process can - there is no privilege boundary
	// here to cross.
	if path := os.Getenv(awsTokenEnv); path != "" {
		if _, err := os.Stat(path); err == nil { //nolint:gosec
			return &wifSource{provider: WIFProviderAWS, exchange: oidcPayload(awsTokenSource())}, nil
		}
	}
	if path := os.Getenv(azureFederatedTokenEnv); path != "" {
		if _, err := os.Stat(path); err == nil { //nolint:gosec
			return &wifSource{provider: WIFProviderAzure, exchange: oidcPayload(azureFederatedTokenSource())}, nil
		}
	}
	if probeMetadata(ctx, meta, gcpProbeURL, "Metadata-Flavor", "Google") {
		return &wifSource{provider: WIFProviderGCP, exchange: oidcPayload(gcpTokenSourceAt(meta, gcpIMDSURL, audience)), meta: meta}, nil
	}
	if probeMetadata(ctx, meta, azureProbeURL, "Metadata", "true") {
		src, err := azureExchangeSource(cfg, meta)
		if err != nil {
			meta.CloseIdleConnections()
			return nil, err
		}
		return &wifSource{provider: WIFProviderAzure, exchange: src, meta: meta}, nil
	}
	meta.CloseIdleConnections()

	// developer is always last: a real cloud credential must win over a
	// developer's laptop session, in every SDK.
	direct, err := developerSourceFor(devDir, target)
	switch {
	case err == nil:
		// Not an error - a developer laptop is exactly this case - but on a server it
		// means no cloud identity answered, which an operator wants to see.
		log.Warn("WIF auto-detection selected the developer credential: no Kubernetes, AWS or Azure token file, and neither the GCP metadata server nor Azure IMDS answered")
		return &wifSource{provider: WIFProviderDeveloper, direct: direct}, nil
	case errors.Is(err, errNoDeveloperCredential):
		// Nothing on this machine - fall through to the generic error.
	default:
		// A credential exists but cannot be used (expired, unreadable, wrong
		// mode). Saying so beats "nothing matched".
		return nil, err
	}
	return nil, ErrWIFNotConfigured
}

// azureExchangeSource picks the Azure credential path: the AKS Workload
// Identity projected token file when present, otherwise the IMDS
// managed-identity endpoint. The IMDS path refuses to run with the generic
// default audience - Azure AD rejects a bare "westyx-nexus" resource, so
// failing fast with guidance beats a confusing 400 from IMDS.
func azureExchangeSource(cfg *WIFConfig, meta *http.Client) (ExchangePayloadFunc, error) {
	if path := os.Getenv(azureFederatedTokenEnv); path != "" {
		return oidcPayload(azureFederatedTokenSource()), nil
	}
	audience := cfg.Audience
	if !strings.HasPrefix(audience, "api://") || audience == "api://" || strings.ContainsFunc(audience, unicode.IsSpace) {
		return nil, fmt.Errorf("%w: the Azure IMDS path requires WIFConfig.Audience set to your app registration's Application ID URI, api://<client-id> - IMDS mints a token for whatever resource is named, so any other value would send Nexus a token meant for something else", ErrWIFNotConfigured)
	}
	return oidcPayload(azureTokenSourceAt(meta, azureIMDSURL, audience)), nil
}

// k8sTokenSource reads the projected service-account token from disk on every
// call. The file is rotated by kubelet, so re-reading is the correct way to
// pick up a refreshed token.
func k8sTokenSource() TokenSourceFunc {
	return func(_ context.Context) (string, error) {
		token, err := readTokenFile(k8sTokenPath, maxTokenFileBytes)
		if err != nil {
			return "", fmt.Errorf("%w: reading the k8s service-account token: %w", ErrWIFNotConfigured, err)
		}
		return token, nil
	}
}

// awsTokenSource reads the IRSA web-identity token from the path configured
// in $AWS_WEB_IDENTITY_TOKEN_FILE. AWS rotates this file on a schedule; the
// SDK reads it fresh on every refresh.
func awsTokenSource() TokenSourceFunc {
	return func(_ context.Context) (string, error) {
		path := os.Getenv(awsTokenEnv)
		if path == "" {
			return "", fmt.Errorf("%w: %s is not set", ErrWIFNotConfigured, awsTokenEnv)
		}
		token, err := readTokenFile(path, maxTokenFileBytes)
		if err != nil {
			return "", fmt.Errorf("%w: reading the AWS web-identity token: %w", ErrWIFNotConfigured, err)
		}
		return token, nil
	}
}

// azureFederatedTokenSource reads the AKS Workload Identity projected token
// from the path configured in $AZURE_FEDERATED_TOKEN_FILE. Kubelet rotates
// the file; the SDK reads it fresh on every refresh. The token's audience is
// fixed by the federated credential on the Azure side - no IMDS call and no
// SDK-side resource string involved.
func azureFederatedTokenSource() TokenSourceFunc {
	return func(_ context.Context) (string, error) {
		path := os.Getenv(azureFederatedTokenEnv)
		if path == "" {
			return "", fmt.Errorf("%w: %s is not set", ErrWIFNotConfigured, azureFederatedTokenEnv)
		}
		token, err := readTokenFile(path, maxTokenFileBytes)
		if err != nil {
			return "", fmt.Errorf("%w: reading the Azure federated token: %w", ErrWIFNotConfigured, err)
		}
		return token, nil
	}
}

// readTokenFile reads a projected token file: through any symlink (the kubelet
// publishes projected volumes through a ..data symlink), refusing anything that is
// not a regular file - a FIFO would block, a device would never end - and anything
// longer than limit, with surrounding whitespace removed.
func readTokenFile(path string, limit int) (string, error) {
	f, err := openCredentialFile(path, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return "", err
	}
	if len(data) > limit {
		return "", fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return strings.TrimSpace(string(data)), nil
}

// newMetadataClient returns the client for cloud metadata services. It never uses a
// proxy - a metadata token routed through $HTTP_PROXY would hand a live identity
// token to the proxy - never follows a redirect, keeps no cookies and bounds every
// request to imdsTimeout.
func newMetadataClient() *http.Client {
	return &http.Client{
		Timeout: imdsTimeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: imdsTimeout}).DialContext,
			ResponseHeaderTimeout: imdsTimeout,
			MaxIdleConns:          1,
			IdleConnTimeout:       30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("nexus: a metadata service does not redirect - refusing to follow")
		},
	}
}

// readMetadata reads a metadata response body, failing past maxMetadataBytes
// rather than handing on a truncated token.
func readMetadata(resp *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxMetadataBytes {
		return nil, fmt.Errorf("the response is larger than %d bytes", maxMetadataBytes)
	}
	return body, nil
}

// gcpTokenSourceAt fetches an identity token from the GCE metadata server at
// baseURL, which requires the Metadata-Flavor: Google header.
func gcpTokenSourceAt(meta *http.Client, baseURL, audience string) TokenSourceFunc {
	endpoint := fmt.Sprintf("%s?audience=%s", baseURL, url.QueryEscape(audience))
	return func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Metadata-Flavor", "Google")
		resp, err := meta.Do(req)
		if err != nil {
			return "", fmt.Errorf("%w: GCP metadata: %w", ErrWIFNotConfigured, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("%w: GCP metadata returned %d", ErrWIFNotConfigured, resp.StatusCode)
		}
		body, err := readMetadata(resp)
		if err != nil {
			return "", fmt.Errorf("%w: reading GCP metadata response: %w", ErrWIFNotConfigured, err)
		}
		// GCP returns the token as a plain string body.
		return string(body), nil
	}
}

// azureTokenSourceAt fetches an OAuth token from Azure IMDS at baseURL, which
// requires the Metadata: true header and an api-version query parameter. The
// audience has already been checked by azureExchangeSource.
func azureTokenSourceAt(meta *http.Client, baseURL, audience string) TokenSourceFunc {
	endpoint := fmt.Sprintf("%s?api-version=2018-02-01&resource=%s", baseURL, url.QueryEscape(audience))
	return func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Metadata", "true")
		resp, err := meta.Do(req)
		if err != nil {
			return "", fmt.Errorf("%w: Azure IMDS: %w", ErrWIFNotConfigured, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("%w: Azure IMDS returned %d", ErrWIFNotConfigured, resp.StatusCode)
		}
		body, err := readMetadata(resp)
		if err != nil {
			return "", fmt.Errorf("%w: reading Azure IMDS response: %w", ErrWIFNotConfigured, err)
		}
		var parsed struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return "", fmt.Errorf("%w: decoding Azure IMDS response: %w", ErrWIFNotConfigured, err)
		}
		if parsed.AccessToken == "" {
			return "", fmt.Errorf("%w: Azure IMDS returned empty access_token", ErrWIFNotConfigured)
		}
		return parsed.AccessToken, nil
	}
}

// probeMetadata reports whether a metadata service answers 200 at probeURL with the
// header it requires. Used by auto-detection; consumes no token. It honours ctx and
// drains what it reads.
func probeMetadata(ctx context.Context, meta *http.Client, probeURL, header, value string) bool {
	// The metadata services are HTTP-only link-local endpoints; there is no TLS to use.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil) // nosemgrep: problem-based-packs.insecure-transport.go-stdlib.http-customized-request.http-customized-request
	if err != nil {
		return false
	}
	req.Header.Set(header, value)
	resp, err := meta.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxMetadataBytes))
	return resp.StatusCode == http.StatusOK
}

// tokenExchangeRequest is the request body sent to /v1/auth/token-exchange.
type tokenExchangeRequest struct {
	OIDCToken string `json:"oidc_token"`
}

// awsExchangeRequest is the aws_iam token-exchange body.
type awsExchangeRequest struct {
	Provider      WIFProvider   `json:"provider"`
	AWSSTSRequest awsSTSRequest `json:"aws_sts_request"`
}

type awsSTSRequest struct {
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// tokenExchangeResponse is the response body from /v1/auth/token-exchange.
//
// WIFProvider is typed but deliberately has no validating unmarshaler: the
// server populates it, so a provider the backend adds later must still decode -
// otherwise the session token in the same body would be discarded.
type tokenExchangeResponse struct {
	SessionToken string      `json:"session_token"`
	TokenType    string      `json:"token_type"`
	ExpiresIn    int64       `json:"expires_in"`
	ServiceKind  string      `json:"service_kind"`
	WIFProvider  WIFProvider `json:"wif_provider"`
}
