package nexus

// Goroutine-leak detection, hand-written.
//
// goleak is the ecosystem's tool for this and it is deliberately not used: the
// core module advertises an empty go.sum, lint:tidy asserts it, and a test-only
// import still appears in go.mod. So the check is built from the standard library.
// It reads runtime.Stack rather than counting with runtime.NumGoroutine, because a
// count says a goroutine survived and a stack says which one - and the second is
// what makes a failure actionable.

import (
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// hexAddress matches the pointer values Go prints in a stack frame's arguments.
var hexAddress = regexp.MustCompile(`0x[0-9a-f]+`)

// goroutineSnapshot returns the current goroutine stacks, keyed by the top frame
// of each, excluding the ones the test binary and the runtime always hold.
func goroutineSnapshot() map[string]string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}

	out := map[string]string{}
	for _, stack := range strings.Split(string(buf), "\n\n") {
		stack = strings.TrimSpace(stack)
		if stack == "" || isInfrastructureGoroutine(stack) {
			continue
		}
		// The whole stack minus its header line (goroutine id and state) and with
		// pointer addresses masked: two goroutines parked in the same place still
		// count twice, which a top-frame key would collapse into one.
		body := stack
		if _, rest, ok := strings.Cut(stack, "\n"); ok {
			body = rest
		}
		key := hexAddress.ReplaceAllString(body, "0x?")
		for i := 0; ; i++ {
			candidate := key + "#" + strconv.Itoa(i)
			if _, taken := out[candidate]; !taken {
				out[candidate] = stack
				break
			}
		}
	}
	return out
}

// isInfrastructureGoroutine reports whether a stack belongs to the test binary or
// the runtime rather than to code under test.
//
// httptest's own server goroutines are excluded: a test's server outlives the
// client on purpose - t.Cleanup closes it after the client - so counting them
// would report the harness as a leak. The transport's connection goroutines are
// NOT excluded, because whether they survive is a real question about Close.
func isInfrastructureGoroutine(stack string) bool {
	for _, frame := range []string{
		"testing.(*T).Run", "testing.tRunner", "testing.runTests", "testing.(*M).Run",
		"created by runtime", "os/signal.signal_recv",
		"net/http.(*Server).Serve", "net/http.(*conn).serve", "net/http/httptest",
		"goroutineSnapshot",
	} {
		if strings.Contains(stack, frame) {
			return true
		}
	}
	return false
}

// namesThisPackage reports whether a stack contains a frame from the SDK itself.
func namesThisPackage(stack string) bool {
	return strings.Contains(stack, "westyx/nexus/sdk/go.")
}

// assertNoLeakedGoroutines fails the test if a goroutine that was not running at
// the start is still running at the end.
//
// It retries briefly: Close returns once it has waited on the goroutines it owns,
// but the runtime may not have finished unwinding them at the instant the
// assertion runs, and a flaky leak check gets deleted rather than fixed.
func assertNoLeakedGoroutines(t *testing.T, before map[string]string) {
	t.Helper()
	assertQuiet(t, before, "a goroutine survived the client", func(string) bool { return true })
}

// assertQuiet waits for every goroutine matching interesting to disappear, and
// reports the survivors with their stacks if they do not.
//
// The retry is what keeps this from being flaky: Close returns once it has waited on
// the goroutines it owns, but the runtime may not have finished unwinding them at the
// instant the assertion runs - and a flaky leak check gets deleted rather than fixed.
func assertQuiet(t *testing.T, before map[string]string, message string, interesting func(stack string) bool) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		survivors := newGoroutines(before, interesting)
		if len(survivors) == 0 {
			return
		}
		if time.Now().After(deadline) {
			for _, stack := range survivors {
				t.Errorf("%s:\n%s", message, stack)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// newGoroutines returns the stacks running now that were not running in before and
// that the calling test started - itself or through a goroutine it started, at any
// depth. Ownership is read from each stack's "created by ... in goroutine N" line,
// so a goroutine another test left behind can neither fake a leak here nor hide one.
func newGoroutines(before map[string]string, interesting func(stack string) bool) []string {
	self := currentGoroutineID()
	snapshot := goroutineSnapshot()
	creator := map[string]string{}
	for _, stack := range snapshot {
		if id := goroutineID(stack); id != "" {
			creator[id] = creatorID(stack)
		}
	}
	var out []string
	for key, stack := range snapshot {
		if _, existed := before[key]; !existed && interesting(stack) && ownedBy(self, stack, creator) {
			out = append(out, stack)
		}
	}
	return out
}

// ownedBy reports whether the goroutine of stack descends from goroutine self,
// following creator (goroutine id to creator id) up to 64 levels. The stack's own
// "created by" line stands in for a creator that has already exited.
func ownedBy(self, stack string, creator map[string]string) bool {
	id := goroutineID(stack)
	for range 64 {
		parent := creator[id]
		if parent == "" {
			parent = creatorID(stack)
		}
		if parent == self {
			return true
		}
		if parent == "" || parent == id {
			return false
		}
		id, stack = parent, ""
	}
	return false
}

var (
	goroutineHeader = regexp.MustCompile(`^goroutine (\d+) `)
	createdBy       = regexp.MustCompile(`created by .* in goroutine (\d+)`)
)

func goroutineID(stack string) string {
	if m := goroutineHeader.FindStringSubmatch(stack); m != nil {
		return m[1]
	}
	return ""
}

func creatorID(stack string) string {
	if stack == "" {
		return ""
	}
	if m := createdBy.FindStringSubmatch(stack); m != nil {
		return m[1]
	}
	return ""
}

func currentGoroutineID() string {
	buf := make([]byte, 64)
	return goroutineID(string(buf[:runtime.Stack(buf, false)]))
}

// ── The tests ────────────────────────────────────────────────────────────────

// Close must release everything the client started: the stream loop, the
// background sync workers, the pre-emptive session refresh and every timer.
func TestNoGoroutineLeak_AfterClose(t *testing.T) {
	before := goroutineSnapshot()

	srv := hardeningServer(t, syncBody("", `{"tls.key":{"value":"PEM","version":1,"type":"file"}}`))
	// No HTTPClient: the SDK builds its own, which is the case in which Close
	// promises to release the connections as well as the goroutines. The server is
	// plain http on a loopback address, which the config check allows.
	client, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey})
	if err != nil {
		t.Fatal(err)
	}

	// Exercise the paths that start work: a read triggers a background refresh, a
	// sync replaces the cache, and the stream is already running.
	_ = client.GetFlag("anything", false)
	if err := client.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	// The client's own count is the primary evidence; the process-wide stack
	// comparison below adds which goroutine it was when something survives.
	if n := client.liveWorkers.Load(); n != 0 {
		t.Fatalf("%d client goroutines still running after Close", n)
	}

	assertNoLeakedGoroutines(t, before)
}

// A client whose initial sync fails must not leave the background context's work
// running: NewClient cancels it on every error path.
func TestNoGoroutineLeak_AfterAFailedConstruction(t *testing.T) {
	before := goroutineSnapshot()

	srv := hardeningServer(t, `{"not":"a valid sync response"`)
	if _, err := NewClient(t.Context(), Config{BaseURL: srv.URL, APIKey: hardeningKey}); err == nil {
		t.Fatal("expected the construction to fail")
	}

	assertNoLeakedGoroutines(t, before)
}

// With a consumer-supplied http.Client, Close deliberately leaves that client's
// connection pool alone - it is shared with the rest of the application. What must
// still hold is that no goroutine of the SDK's own survives.
func TestNoGoroutineLeak_ConsumerClientKeepsItsPool(t *testing.T) {
	before := goroutineSnapshot()

	srv := hardeningServer(t, syncBody("", ""))
	client, err := NewClient(t.Context(), Config{
		BaseURL: srv.URL, APIKey: hardeningKey, HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}

	assertQuiet(t, before, "an SDK goroutine survived Close", namesThisPackage)
}

// The detector itself has to be able to fail, or it proves nothing. A goroutine
// parked on a channel nobody closes is the shape a leak takes.
func TestNoGoroutineLeak_DetectorCatchesALeak(t *testing.T) {
	before := goroutineSnapshot()

	block := make(chan struct{})
	go func() { <-block }()
	defer close(block)

	// Give the runtime a moment to schedule it, then look for it.
	deadline := time.Now().Add(time.Second)
	for {
		if len(newGoroutines(before, func(string) bool { return true })) > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the leak detector did not see a goroutine parked on a channel - it would not catch a real leak either")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
