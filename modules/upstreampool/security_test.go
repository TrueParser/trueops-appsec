package upstreampool

import (
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestDownstreamPanicReleasesOnlyItsAdmittedGeneration(t *testing.T) {
	p := newPool(Spec{Revision: 1, Targets: []string{"127.0.0.1:10001"}})
	h := Handler{p: p}
	const failure = "fixture downstream panic"
	recovered := false
	func() {
		defer func() {
			recovered = recover() == failure
		}()
		_ = h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://site.test/", nil), caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			u := Update{ExpectedInstance: p.instance, ExpectedRevision: 1, Spec: Spec{Revision: 2, Targets: []string{"127.0.0.1:10002"}}}
			if _, err := p.replace(t.Context(), p.instance, u); err != nil {
				t.Fatal(err)
			}
			panic(failure)
		}))
	}()
	status := p.status(p.instance)
	if !recovered || status.Revision != 2 || status.Active != 0 || len(status.Draining) != 0 {
		t.Fatal("unwinding a failed request leaked its lease or changed the active generation")
	}
	t.Log("downstream panic propagates while the retired generation lease is released")
}

func TestRevisionExhaustionNeverWrapsOrReplacesServingTargets(t *testing.T) {
	p := newPool(Spec{Revision: math.MaxUint64 - 1, Targets: []string{"127.0.0.1:10001"}})
	u := Update{ExpectedInstance: p.instance, ExpectedRevision: math.MaxUint64 - 1, Spec: Spec{Revision: math.MaxUint64, Targets: []string{"127.0.0.1:10002"}}}
	if _, err := p.replace(t.Context(), p.instance, u); err != nil {
		t.Fatal(err)
	}
	if _, err := p.replace(t.Context(), p.instance, u); err != nil {
		t.Fatal("exact retry at the maximum revision must remain idempotent", err)
	}
	for _, revision := range []uint64{0, 1, math.MaxUint64} {
		candidate := Update{ExpectedInstance: p.instance, ExpectedRevision: math.MaxUint64, Spec: Spec{Revision: revision, Targets: []string{"127.0.0.1:10003"}}}
		if _, err := p.replace(t.Context(), p.instance, candidate); err == nil {
			t.Fatal("revision exhaustion accepted a wrapped or conflicting update")
		}
	}
	status := p.status(p.instance)
	if status.Revision != math.MaxUint64 || len(status.Targets) != 1 || status.Targets[0] != "127.0.0.1:10002" {
		t.Fatal("revision exhaustion modified serving targets")
	}
	t.Log("maximum revision accepts exact retry, rejects wraparound and preserves the serving target")
}
