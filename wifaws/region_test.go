package wifaws

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

func TestValidateRegion(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"eu-central-1", "us-gov-west-1", "ap-southeast-4", "il-central-1", "mx-central-1", "us-east-1"} {
		if err := validateRegion(ok); err != nil {
			t.Errorf("validateRegion(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"cn-north-1", "us-iso-east-1", "us-isob-east-1", "us-isof-south-1", "eu-isoe-west-1",
		"eusc-de-east-1", "eu-central-1.evil.com", "EU-CENTRAL-1", "", "eu_central_1", "eu-central-1/x"} {
		if err := validateRegion(bad); err == nil {
			t.Errorf("validateRegion(%q) accepted it", bad)
		}
	}
}

// The backend replays only sts.<region>.amazonaws.com hosts.
var backendSTSHostAllowlist = regexp.MustCompile(`^sts(\.[a-z0-9-]+)?\.amazonaws\.com$`)

func TestSignPayload_HostIsAllowlisted(t *testing.T) {
	for _, region := range []string{"eu-central-1", "us-gov-west-1"} {
		staticCreds(t, region, "")
		payload, err := ExchangePayload(t.Context(), Config{})
		if err != nil {
			t.Fatal(err)
		}
		cred, err := payload(t.Context(), nexus.ExchangeTarget{ServerID: "svc.westyx.dev"})
		if err != nil {
			t.Fatal(err)
		}
		host := header(cred.(nexus.AWSSignedRequest).Headers, "Host")
		if !backendSTSHostAllowlist.MatchString(host) {
			t.Errorf("%s: signed host %q is not one the backend replays", region, host)
		}
	}
}

func TestExchangePayload_RefusesUnservedPartitions(t *testing.T) {
	staticCreds(t, "cn-north-1", "")
	if _, err := ExchangePayload(t.Context(), Config{}); err == nil || !strings.Contains(err.Error(), "cn-north-1") {
		t.Fatalf("a China region from the AWS chain = %v, want a refusal naming it", err)
	}
	if _, err := ExchangePayload(t.Context(), Config{Region: "eusc-de-east-1"}); err == nil {
		t.Fatal("a European Sovereign Cloud region was accepted")
	}
}

// fakeIMDS is an IMDSv2 server: a token, the instance region and one role's
// temporary credentials.
func fakeIMDS(t *testing.T, ln net.Listener, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			_, _ = w.Write([]byte("imds-token"))
		case r.URL.Path == "/latest/dynamic/instance-identity/document":
			_, _ = w.Write([]byte(`{"region":"eu-west-1","instanceId":"i-0","accountId":"111111111111"}`))
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			_, _ = w.Write([]byte("nexus-role"))
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/nexus-role":
			fmt.Fprintf(w, `{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"ASIAEXAMPLE","SecretAccessKey":"secret","Token":"session","Expiration":%q}`,
				time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// nonLoopbackListener: Go's ProxyFromEnvironment never proxies loopback, so only a
// non-loopback address proves the metadata client refuses the proxy itself.
func nonLoopbackListener(t *testing.T) net.Listener {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
			if ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(ipn.IP.String(), "0")); err == nil {
				return ln
			}
		}
	}
	t.Skip("no non-loopback IPv4 address to listen on")
	return nil
}

// isolatedAWSEnv clears every credential source but IMDS.
func isolatedAWSEnv(t *testing.T) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION",
		"AWS_PROFILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_WEB_IDENTITY_TOKEN_FILE",
		"AWS_EC2_METADATA_DISABLED", "AWS_EC2_METADATA_SERVICE_ENDPOINT", "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE", "NO_PROXY", "no_proxy"} {
		t.Setenv(k, "")
	}
	t.Setenv("AWS_CONFIG_FILE", empty)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", empty)
}

func recordingProxy(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var n atomic.Int64
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(p.Close)
	return p, &n
}

// Not parallel: t.Setenv.
func TestMetadata_NoProxy(t *testing.T) {
	isolatedAWSEnv(t)
	var hits atomic.Int64
	md := fakeIMDS(t, nonLoopbackListener(t), &hits)
	proxy, through := recordingProxy(t)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", md.URL)

	payload, err := ExchangePayload(t.Context(), Config{})
	if err != nil {
		t.Fatalf("ExchangePayload: %v", err)
	}
	if _, err := payload(t.Context(), nexus.ExchangeTarget{ServerID: "svc.westyx.dev"}); err != nil {
		t.Fatalf("signing with IMDS credentials: %v", err)
	}
	if n := through.Load(); n != 0 {
		t.Fatalf("%d AWS metadata requests went through HTTP_PROXY", n)
	}
	if hits.Load() == 0 {
		t.Fatal("the fake IMDS was never reached")
	}
}

func TestMetadata_RefusesRedirect(t *testing.T) {
	isolatedAWSEnv(t)
	var landed atomic.Int64
	elsewhere := fakeIMDS(t, nonLoopbackListener(t), &landed)
	md := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(md.Close)
	t.Setenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", md.URL)
	t.Setenv("AWS_REGION", "eu-west-1")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if payload, err := ExchangePayload(ctx, Config{}); err == nil {
		_, _ = payload(ctx, nexus.ExchangeTarget{ServerID: "svc.westyx.dev"})
	}
	if n := landed.Load(); n != 0 {
		t.Fatalf("%d metadata requests followed the redirect", n)
	}
}

// The IMDS endpoint configured in the shared config file is still honoured.
func TestMetadata_HonoursEndpointFromSharedConfig(t *testing.T) {
	isolatedAWSEnv(t)
	var hits atomic.Int64
	md := fakeIMDS(t, nonLoopbackListener(t), &hits)
	conf := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(conf, []byte("[default]\nec2_metadata_service_endpoint = "+md.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", conf)
	payload, err := ExchangePayload(t.Context(), Config{})
	if err != nil {
		t.Fatalf("ExchangePayload: %v", err)
	}
	if _, err := payload(t.Context(), nexus.ExchangeTarget{ServerID: "svc.westyx.dev"}); err != nil {
		t.Fatalf("signing: %v", err)
	}
	if hits.Load() == 0 {
		t.Fatal("the IMDS endpoint from the shared config was not used")
	}
}
