// Package wifaws implements the Nexus aws_iam Workload Identity Federation
// provider: it SigV4-signs an AWS STS GetCallerIdentity request with the
// workload's IAM credentials and hands the signed request to Nexus, which
// replays it against a pinned STS endpoint. A valid signature proves the
// caller's IAM role, which Nexus matches against an aws_iam trust policy.
//
// This is the WIF path for AWS compute that has IAM credentials but no OIDC
// token: ECS/Fargate, Lambda and plain EC2. EKS workloads should use the
// "aws" (IRSA) or "kubernetes" provider in the core module instead, which need
// no AWS SDK at all.
//
// The provider lives in its own module because signing requires the AWS SDK
// for Go, and Go has no notion of an optional dependency: were this in the
// core module, every Nexus consumer would carry the AWS SDK whether or not
// they run on AWS.
//
// # Usage
//
//	payload, err := wifaws.ExchangePayload(ctx, wifaws.Config{})
//	if err != nil {
//	    return err
//	}
//
//	client, err := nexus.NewClient(ctx, nexus.Config{
//	    BaseURL: "https://blue-ocean-a5rx7.westyx.dev",
//	    WIF:     &nexus.WIFConfig{Enabled: true, ExchangePayload: payload},
//	})
//
// The client passes its own BaseURL host to the payload producer, which signs
// it into X-Nexus-Server-ID. Set Config.ServerID only when building a payload
// outside a client.
package wifaws

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

const (
	// serverIDHeader binds a signed request to one Nexus service. It is signed,
	// so a captured request cannot be replayed against a different deployment.
	serverIDHeader = "X-Nexus-Server-ID"

	// stsBody is the only STS action used. GetCallerIdentity requires no
	// permissions and returns the caller's identity, which is all Nexus needs.
	stsBody = "Action=GetCallerIdentity&Version=2011-06-15"
)

// Config configures the aws_iam exchange source.
type Config struct {
	// ServerID is the host of the Nexus BaseURL, e.g.
	// "blue-ocean-a5rx7.westyx.dev". It is signed into X-Nexus-Server-ID and
	// Nexus verifies it against its own value, so a signed request captured in
	// transit is valid for this one service only.
	//
	// Optional: a Nexus client passes its own BaseURL host, which is where this
	// value comes from. Set it only when producing a payload outside a client -
	// and then it must agree with that client's host.
	ServerID string

	// Region pins the STS endpoint (sts.<region>.amazonaws.com). When empty the
	// region comes from the standard AWS configuration chain: environment,
	// shared config, or the instance's own region via IMDS. It must be a commercial
	// or GovCloud region: the China partition, the ISO partitions and the European
	// Sovereign Cloud are refused, because Nexus does not replay their STS hosts.
	Region string
}

// ExchangePayload returns an exchange-payload producer for the aws_iam
// provider, ready to assign to nexus.WIFConfig.ExchangePayload.
//
// The AWS credential provider is resolved once, here, because it caches and
// auto-refreshes rotating credentials; ctx bounds that resolution. Each session
// refresh then signs a fresh request, so the SigV4 timestamp always stays
// inside STS's validity window.
func ExchangePayload(ctx context.Context, cfg Config) (nexus.ExchangePayloadFunc, error) {
	configured := strings.TrimSpace(cfg.ServerID)

	// WithEC2IMDSRegion falls back to the instance's own region via IMDS when no
	// region is set in the environment: plain EC2, a primary aws_iam use case,
	// does not export AWS_REGION the way ECS and Lambda do. ctx is threaded in so
	// a caller-imposed deadline actually bounds that probe.
	awsCfg, err := loadAWSConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("wifaws: loading AWS configuration: %w", err)
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = awsCfg.Region
	}
	if region == "" {
		return nil, fmt.Errorf("wifaws: no AWS region configured - set Config.Region or the standard AWS region configuration (AWS_REGION)")
	}
	if err := validateRegion(region); err != nil {
		return nil, err
	}

	creds := awsCfg.Credentials
	return func(ctx context.Context, target nexus.ExchangeTarget) (nexus.ExchangeCredential, error) {
		serverID, err := resolveServerID(configured, target.ServerID)
		if err != nil {
			return nil, err
		}
		return signPayload(ctx, creds, region, serverID)
	}, nil
}

// loadAWSConfig loads the standard AWS configuration chain with every metadata
// request - the EC2 instance region and role credentials from IMDS, and container
// credentials (ECS, EKS Pod Identity) - on a client that never uses a proxy and
// never follows a redirect. The AWS SDK's default client honours $HTTP_PROXY,
// which would route the IMDSv2 token and the role's temporary credentials through
// the proxy. STS and SSO credential sources keep the default client: they reach
// public AWS endpoints and may legitimately need the proxy.
//
// Two passes, so the IMDS client is built from the resolved configuration and
// keeps the IMDS endpoint and endpoint mode set in the environment or the shared
// config file. The first pass makes no metadata request: credentials are resolved
// lazily, and it asks IMDS for no region.
func loadAWSConfig(ctx context.Context) (aws.Config, error) {
	meta := metadataHTTPClient()
	base, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return aws.Config{}, err
	}
	imdsClient := imds.NewFromConfig(base, func(o *imds.Options) { o.HTTPClient = meta })
	return awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithEC2IMDSRegion(func(o *awsconfig.UseEC2IMDSRegion) { o.Client = imdsClient }),
		awsconfig.WithEC2RoleCredentialOptions(func(o *ec2rolecreds.Options) { o.Client = imdsClient }),
		awsconfig.WithEndpointCredentialOptions(func(o *endpointcreds.Options) { o.HTTPClient = meta }),
	)
}

// metadataHTTPClient is the client for AWS metadata endpoints: no proxy, no
// redirects, bounded phases.
func metadataHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			ResponseHeaderTimeout: 5 * time.Second,
			MaxIdleConns:          2,
			IdleConnTimeout:       30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("wifaws: an AWS metadata endpoint does not redirect - refusing to follow")
		},
	}
}

// resolveServerID picks the host the request is signed for. A configured value
// that disagrees with the client's own host is refused rather than preferred:
// the signed request would be bound to a host the client never calls, so it
// would fail against Nexus while looking correctly configured.
func resolveServerID(configured, fromClient string) (string, error) {
	fromClient = strings.TrimSpace(fromClient)
	switch {
	case configured == "":
		if fromClient == "" {
			return "", fmt.Errorf("wifaws: no server id - a Nexus client passes its BaseURL host automatically; set Config.ServerID when building a payload outside one")
		}
		return fromClient, nil
	case fromClient == "", strings.EqualFold(configured, fromClient):
		return configured, nil
	default:
		return "", fmt.Errorf("wifaws: Config.ServerID %q does not match the client's BaseURL host %q - the signed request would be bound to a host the client never calls", configured, fromClient)
	}
}

// stsHost returns the STS endpoint host for a region validateRegion accepted -
// commercial or GovCloud, both under amazonaws.com.
func stsHost(region string) string {
	return "sts." + region + ".amazonaws.com"
}

// signPayload retrieves the current AWS credentials and SigV4-signs a
// GetCallerIdentity request bound to the Nexus server-id. The request is never
// sent to AWS from here - Nexus replays it.
func signPayload(ctx context.Context, creds aws.CredentialsProvider, region, serverID string) (nexus.ExchangeCredential, error) {
	if creds == nil {
		return nil, fmt.Errorf("wifaws: no AWS credentials provider available")
	}
	resolved, err := creds.Retrieve(ctx)
	if err != nil {
		return nil, fmt.Errorf("wifaws: resolving AWS credentials: %w", err)
	}

	host := stsHost(region)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/", strings.NewReader(stsBody))
	if err != nil {
		return nil, fmt.Errorf("wifaws: building STS request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Set before signing so the header becomes part of the SigV4 signature.
	req.Header.Set(serverIDHeader, serverID)

	payloadHash := sha256.Sum256([]byte(stsBody))
	signer := v4.NewSigner()
	if err := signer.SignHTTP(ctx, resolved, req, hex.EncodeToString(payloadHash[:]), "sts", region, time.Now().UTC()); err != nil {
		return nil, fmt.Errorf("wifaws: signing STS request: %w", err)
	}

	headers := make(map[string]string, len(req.Header)+1)
	for name := range req.Header {
		headers[name] = req.Header.Get(name)
	}
	// net/http carries the Host on req.Host / req.URL rather than in req.Header,
	// and the backend needs it among the signed headers it replays.
	headers["Host"] = host

	return nexus.AWSSignedRequest{Headers: headers, Body: stsBody}, nil
}
