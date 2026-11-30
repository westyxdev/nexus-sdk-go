package openfeature

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"testing"

	of "github.com/open-feature/go-sdk/openfeature"
	nexus "github.com/westyxdev/nexus-sdk-go"
)

// X13: a value from the backend's own /v1/sync fixture comes back the same through
// the provider's int, float and object resolutions as through the client.
func TestValueFidelity_ThroughTheProvider(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("testdata/sync/secret_key.json") // a copy of the core fixture: the module is tested on its own on a tag
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sync" {
			_, _ = w.Write(body)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	client, err := nexus.NewClient(t.Context(), nexus.Config{BaseURL: srv.URL, APIKey: "wxs_" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	p, err := NewProvider(client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)

	if d := p.IntEvaluation(ctx, "big", 0, nil); d.Error() != nil || d.Value != 9007199254740993 {
		t.Errorf("IntEvaluation(big) = %d, %v", d.Value, d.Error())
	}
	if d := p.FloatEvaluation(ctx, "big", 0, nil); d.Error() == nil {
		t.Errorf("FloatEvaluation(big) = %v without TYPE_MISMATCH", d.Value)
	}
	for _, key := range []string{"big_in_list", "limits", "nothing", "empty", "enabled"} {
		want, _ := client.GetConfig(key)
		d := p.ObjectEvaluation(ctx, key, "default", of.FlattenedContext{})
		if d.Error() != nil || !reflect.DeepEqual(d.Value, want) {
			t.Errorf("ObjectEvaluation(%s) = %#v, %v; client says %#v", key, d.Value, d.Error(), want)
		}
	}
	list, _ := p.ObjectEvaluation(ctx, "big_in_list", nil, of.FlattenedContext{}).Value.([]any)
	if len(list) != 2 || list[0] != json.Number("9007199254740993") {
		t.Errorf("big_in_list through the provider = %#v", list)
	}
}
