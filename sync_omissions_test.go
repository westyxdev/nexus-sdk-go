package nexus_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	nexus "github.com/westyxdev/nexus-sdk-go"
)

// The server leaves out a secret that has no value and a config whose secret reference does not
// resolve, and reports both in a top-level "errors" array. These pin how the client reads that.
const syncWithEverything = `{"synced_at":"2026-10-03T08:00:00Z","key_type":"sk",
 "configs":{"DATABASE_URL":{"value":"postgres://db/app","source":"service"}},
 "secrets":{"DB_PASSWORD":{"value":"s3cret","version":1,"type":"text","source":"service"}}}`

const syncWithOmissions = `{"synced_at":"2026-10-03T08:01:00Z","key_type":"sk",
 "errors":[
  {"code":"config_unresolved_secret","resource_type":"config","key":"DATABASE_URL","secret":"DB_PASSWORD","detail":"config \"DATABASE_URL\" was not delivered"},
  {"code":"secret_not_set","resource_type":"secret","key":"DB_PASSWORD","detail":"secret \"DB_PASSWORD\" is declared but has no value yet"}]}`

func omissionsServer(t *testing.T, calls *atomic.Int64) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if calls.Add(1) == 1 {
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte(syncWithEverything))
			return
		}
		w.Header().Set("ETag", `"v2"`)
		_, _ = w.Write([]byte(syncWithOmissions))
	})
	return httptest.NewServer(mux)
}

func TestSync_ValuesTheServerStopsDeliveringAreDropped(t *testing.T) {
	t.Parallel()
	var calls atomic.Int64
	srv := omissionsServer(t, &calls)
	defer srv.Close()
	client, _ := newTestClient(t, testSKKey, 60*time.Second, srv)

	if v, err := client.GetSecret("DB_PASSWORD"); err != nil || v != "s3cret" {
		t.Fatalf("first sync: GetSecret = %q, %v", v, err)
	}
	if _, ok := client.GetConfig("DATABASE_URL"); !ok {
		t.Fatal("first sync: DATABASE_URL missing")
	}

	// The second payload carries the unknown "errors" array and neither value.
	if err := client.Sync(context.Background()); err != nil {
		t.Fatalf("a payload with an errors array must parse: %v", err)
	}
	if v, err := client.GetSecret("DB_PASSWORD"); !errors.Is(err, nexus.ErrSecretNotFound) {
		t.Fatalf("after the omission: GetSecret = %q, %v; want ErrSecretNotFound", v, err)
	}
	if v, ok := client.GetConfig("DATABASE_URL"); ok {
		t.Fatalf("after the omission: GetConfig still serves %q", v)
	}
}
