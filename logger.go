package nexus

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
)

// Log component names. Every record the SDK emits carries one of these as its
// "component" attribute, so a consumer can route or filter the SDK's three
// subsystems independently.
const (
	logComponentClient = "client"
	logComponentStream = "stream"
	logComponentWIF    = "wif"
)

// resolveLogger returns the base logger to use for a client, plus per-component
// children. A nil Config.Logger discards output: slog.DiscardHandler is a
// no-op handler, so building records costs nothing measurable and no call site
// needs a nil check.
func resolveLogger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return slog.New(guardedHandler{inner: l.Handler()})
}

// guardedHandler contains a panic in the consumer's handler. The SDK logs from its
// own goroutines, where a panic would end the host process - and from the panic
// recovery itself, where a second panic could not be recovered at all. A record
// whose handler panics is dropped and the panic becomes Handle's error, which slog
// discards; the SDK carries on.
type guardedHandler struct{ inner slog.Handler }

func (g guardedHandler) Enabled(ctx context.Context, level slog.Level) (enabled bool) {
	defer func() {
		if recover() != nil {
			enabled = false
		}
	}()
	return g.inner.Enabled(ctx, level)
}

func (g guardedHandler) Handle(ctx context.Context, r slog.Record) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("nexus: the log handler panicked: %v", p)
		}
	}()
	return g.inner.Handle(ctx, r)
}

func (g guardedHandler) WithAttrs(attrs []slog.Attr) (h slog.Handler) {
	defer func() {
		if recover() != nil {
			h = g
		}
	}()
	return guardedHandler{inner: g.inner.WithAttrs(attrs)}
}

func (g guardedHandler) WithGroup(name string) (h slog.Handler) {
	defer func() {
		if recover() != nil {
			h = g
		}
	}()
	return guardedHandler{inner: g.inner.WithGroup(name)}
}

// component returns a logger scoped to one SDK subsystem.
func component(l *slog.Logger, name string) *slog.Logger {
	return l.With("component", name)
}

// LogStartupEnv names the variable that, set to "1" on a client with no Logger,
// writes the startup summary to standard error.
const LogStartupEnv = "WESTYX_NEXUS_LOG_STARTUP"

// startupNamesLimit caps each list so a large service stays one readable line.
const startupNamesLimit = 50

// reportStartup logs the names the first sync delivered, never a value.
func (c *Client) reportStartup(withoutLogger bool) {
	c.mu.RLock()
	configs := startupNames(slices.Collect(maps.Keys(c.snapshot.configs)))
	secrets := startupNames(slices.Collect(maps.Keys(c.snapshot.secrets)))
	flags := startupNames(slices.Collect(maps.Keys(c.snapshot.flags)))
	c.mu.RUnlock()

	c.log.Info("client loaded", "configs", configs, "secrets", secrets, "flags", flags)
	if withoutLogger && os.Getenv(LogStartupEnv) == "1" {
		out := c.startupOutput
		if out == nil {
			out = os.Stderr
		}
		_, _ = fmt.Fprintf(out, "westyx-nexus: client loaded configs=[%s] secrets=[%s] flags=[%s]\n",
			strings.Join(configs, ", "), strings.Join(secrets, ", "), strings.Join(flags, ", "))
	}
}

// startupNames sorts the keys and caps them at startupNamesLimit plus a count.
func startupNames(keys []string) []string {
	slices.Sort(keys)
	if len(keys) <= startupNamesLimit {
		return keys
	}
	return append(keys[:startupNamesLimit:startupNamesLimit], fmt.Sprintf("+%d more", len(keys)-startupNamesLimit))
}
