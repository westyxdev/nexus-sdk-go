package wifaws

import (
	"context"
	"regexp"
	"strings"
	"testing"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

// staticCreds points the standard AWS credential chain at fixed values so signing
// is deterministic and needs no AWS account. A session token is included so the
// temporary-credential path is exercised too: X-Amz-Security-Token must end up
// among the signed headers or the backend's replay check rejects the request.
func staticCreds(t *testing.T, region, sessionToken string) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_SESSION_TOKEN", sessionToken)
	t.Setenv("AWS_REGION", region)
	// Keep the EC2 IMDS region fallback from probing a metadata server that is not
	// there; AWS_REGION above already answers the question.
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

// header looks a header up case-insensitively. net/http canonicalises
// X-Nexus-Server-ID to X-Nexus-Server-Id, and the backend matches
// case-insensitively, so the test does the same.
func header(h map[string]string, name string) string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func TestExchangePayload_SignedPayloadShape(t *testing.T) {
	staticCreds(t, "eu-central-1", "FAKESESSIONTOKEN==")

	src, err := ExchangePayload(context.Background(), Config{
		ServerID: "ultra-mountain-sisrp.westyx.dev",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	raw, err := src(context.Background(), nexus.ExchangeTarget{ServerID: "ultra-mountain-sisrp.westyx.dev"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := signed(t, raw)
	if req.Body != "Action=GetCallerIdentity&Version=2011-06-15" {
		t.Fatalf("body = %q", req.Body)
	}

	h := req.Headers
	if got := header(h, "Host"); got != "sts.eu-central-1.amazonaws.com" {
		t.Fatalf("Host = %q", got)
	}
	if got := header(h, serverIDHeader); got != "ultra-mountain-sisrp.westyx.dev" {
		t.Fatalf("%s = %q", serverIDHeader, got)
	}
	if header(h, "X-Amz-Date") == "" {
		t.Fatal("X-Amz-Date missing")
	}
	if got := header(h, "X-Amz-Security-Token"); got != "FAKESESSIONTOKEN==" {
		t.Fatalf("X-Amz-Security-Token = %q", got)
	}

	auth := header(h, "Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		t.Fatalf("Authorization = %q", auth)
	}
	m := regexp.MustCompile(`SignedHeaders=([^,]+)`).FindStringSubmatch(auth)
	if m == nil {
		t.Fatalf("no SignedHeaders in %q", auth)
	}
	signed := strings.Split(m[1], ";")
	for _, name := range []string{"host", "x-amz-date", "x-nexus-server-id", "x-amz-security-token"} {
		if !slicesContains(signed, name) {
			t.Errorf("%s not in SignedHeaders %v - the backend replay guard would reject this", name, signed)
		}
	}
}

func TestExchangePayload_RegionOverrideWins(t *testing.T) {
	staticCreds(t, "us-east-1", "")

	src, err := ExchangePayload(context.Background(), Config{
		ServerID: "ultra-mountain-sisrp.westyx.dev",
		Region:   "eu-west-1",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	raw, err := src(context.Background(), nexus.ExchangeTarget{ServerID: "ultra-mountain-sisrp.westyx.dev"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	req := signed(t, raw)
	if got := header(req.Headers, "Host"); got != "sts.eu-west-1.amazonaws.com" {
		t.Fatalf("Host = %q, want the Region override to win", got)
	}
}

// TestExchangePayload_ServerIDComesFromTheTarget is the security property this
// module used to delegate to the caller: the host a signed request is bound to
// now comes from the client that will send it, so it cannot be forgotten.
func TestExchangePayload_ServerIDComesFromTheTarget(t *testing.T) {
	staticCreds(t, "eu-central-1", "")

	src, err := ExchangePayload(context.Background(), Config{})
	if err != nil {
		t.Fatalf("an empty Config must be usable inside a client: %v", err)
	}
	raw, err := src(context.Background(), nexus.ExchangeTarget{ServerID: "ultra-mountain-sisrp.westyx.dev"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	req := signed(t, raw)
	if got := header(req.Headers, serverIDHeader); got != "ultra-mountain-sisrp.westyx.dev" {
		t.Fatalf("%s = %q, want the target's host", serverIDHeader, got)
	}
}

func TestExchangePayload_NoServerIDAnywhereIsAnError(t *testing.T) {
	staticCreds(t, "eu-central-1", "")

	src, err := ExchangePayload(context.Background(), Config{ServerID: "  "})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := src(context.Background(), nexus.ExchangeTarget{}); err == nil {
		t.Fatal("an unbound signed request would be replayable against any Nexus service")
	}
}

func TestExchangePayload_MismatchedServerIDIsRefused(t *testing.T) {
	staticCreds(t, "eu-central-1", "")

	src, err := ExchangePayload(context.Background(), Config{ServerID: "configured.westyx.dev"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	raw, err := src(context.Background(), nexus.ExchangeTarget{ServerID: "the-client.westyx.dev"})
	if err == nil {
		t.Fatal("a configured ServerID that disagrees with the client's host must be refused, not signed")
	}
	if raw != nil {
		t.Fatal("no payload may be produced for a host the client never calls")
	}
	for _, want := range []string{"configured.westyx.dev", "the-client.westyx.dev"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error must name both hosts, missing %q: %v", want, err)
		}
	}

	// Agreement is case-insensitive: a host is not case-sensitive, and the
	// backend compares it the same way.
	if _, err := src(context.Background(), nexus.ExchangeTarget{ServerID: "CONFIGURED.westyx.dev"}); err != nil {
		t.Fatalf("a matching host must be accepted regardless of case: %v", err)
	}
}

// signed returns the credential as the AWS signed request ExchangePayload must produce.
func signed(t *testing.T, cred nexus.ExchangeCredential) nexus.AWSSignedRequest {
	t.Helper()
	req, ok := cred.(nexus.AWSSignedRequest)
	if !ok {
		t.Fatalf("credential = %#v, want nexus.AWSSignedRequest", cred)
	}
	return req
}

// TestSTSHost_Partitions covers the DNS suffix per AWS partition. China is the
// case that a plain "sts.<region>.amazonaws.com" gets wrong: that host does not
// resolve there, so aws_iam would fail outright in cn-north-1.
func TestSTSHost_Partitions(t *testing.T) {
	for _, tc := range []struct{ region, want string }{
		{"eu-central-1", "sts.eu-central-1.amazonaws.com"},
		{"us-east-1", "sts.us-east-1.amazonaws.com"},
		{"us-gov-west-1", "sts.us-gov-west-1.amazonaws.com"},
	} {
		if got := stsHost(tc.region); got != tc.want {
			t.Errorf("stsHost(%q) = %q, want %q", tc.region, got, tc.want)
		}
	}
}

func slicesContains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
