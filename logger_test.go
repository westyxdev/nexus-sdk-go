package nexus

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestReportStartup_LogsNamesNeverValues(t *testing.T) {
	const secretValue = "s3cr3t-never-logged"
	srv := hardeningServer(t, syncBody(`{"b.config":{"value":1,"source":"service"},"a.config":{"value":2,"source":"service"}}`,
		fmt.Sprintf(`{"db.password":{"value":%q,"version":1,"type":"text"}}`, secretValue)))
	var logs safeBuffer
	newHardeningClient(t, srv, func(cfg *Config) {
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	})

	out := logs.String()
	if !strings.Contains(out, `msg="client loaded"`) || !strings.Contains(out, "configs=\"[a.config b.config]\"") ||
		!strings.Contains(out, "secrets=[db.password]") {
		t.Fatalf("summary missing or unsorted: %s", out)
	}
	if strings.Contains(out, secretValue) {
		t.Fatalf("a secret value reached the log: %s", out)
	}
}

func TestReportStartup_EnvironmentVariableWritesToStandardError(t *testing.T) {
	tests := []struct {
		name       string
		value      string
		withLogger bool
		want       bool
	}{
		{"set, no logger", "1", false, true},
		{"unset", "", false, false},
		{"other value", "true", false, false},
		{"set, with a logger", "1", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(LogStartupEnv, tt.value)
			var stderr bytes.Buffer

			srv := hardeningServer(t, syncBody(`{"api.url":{"value":"x","source":"service"}}`, ""))
			newHardeningClient(t, srv, func(cfg *Config) {
				cfg.testStartupOutput = &stderr
				if tt.withLogger {
					cfg.Logger = slog.New(slog.DiscardHandler)
				}
			})

			got := strings.Contains(stderr.String(), "westyx-nexus: client loaded configs=[api.url]")
			if got != tt.want {
				t.Fatalf("written = %v, want %v: %q", got, tt.want, stderr.String())
			}
		})
	}
}

func TestStartupNames_CapsAndSorts(t *testing.T) {
	t.Parallel()
	keys := make([]string, 0, startupNamesLimit+3)
	for i := startupNamesLimit + 2; i >= 0; i-- {
		keys = append(keys, fmt.Sprintf("k%03d", i))
	}

	names := startupNames(keys)

	if len(names) != startupNamesLimit+1 || names[0] != "k000" || names[len(names)-1] != "+3 more" {
		t.Fatalf("names = %v", names)
	}
}
