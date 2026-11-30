package nexus

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The stream is the client's own: no comment may tell a consumer to start it.
func TestDocs_NoRunStreamInstruction(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{".", "openfeature", "wifaws"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(b, []byte("RunStream(")) {
				t.Errorf("%s still refers to RunStream", f)
			}
		}
	}
}

// Each client writes its startup summary to its own output, so two clients - or
// two tests - never share one.
func TestReportStartup_WritesToConfiguredOutput(t *testing.T) {
	t.Setenv(LogStartupEnv, "1")
	var a, b bytes.Buffer
	for _, tc := range []struct {
		out *bytes.Buffer
		key string
	}{{&a, "alpha"}, {&b, "beta"}} {
		srv := hardeningServer(t, syncBody(`{"`+tc.key+`":{"value":"x","source":"service"}}`, ""))
		newHardeningClient(t, srv, func(cfg *Config) { cfg.testStartupOutput = tc.out })
	}
	if !strings.Contains(a.String(), "configs=[alpha]") || strings.Contains(a.String(), "beta") {
		t.Fatalf("first client's output: %q", a.String())
	}
	if !strings.Contains(b.String(), "configs=[beta]") || strings.Contains(b.String(), "alpha") {
		t.Fatalf("second client's output: %q", b.String())
	}
}
