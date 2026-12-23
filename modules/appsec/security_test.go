package appsec

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestConnectionTokensCannotRemoveOwnedInspectionMetadata(t *testing.T) {
	var calls atomic.Int32
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		for name, want := range map[string]string{
			"Ip": "192.0.2.8", "Uri": "/a%2Fb?x=1&x=2", "Host": "site.test:8080",
			"Verb": "PATCH", "Api-Key": "fixture-engine-key", "User-Agent": "security-fixture", "Http-Version": "11",
		} {
			values := r.Header.Values("X-Crowdsec-Appsec-" + name)
			if len(values) != 1 || values[0] != want {
				t.Errorf("owned inspection metadata %s: got %q", name, values)
			}
		}
		if r.Header.Get("Connection") != "" || r.Header.Get("X-Crowdsec-Appsec-Profile") != "" || r.Header.Get("X-Hop") != "" {
			t.Error("public selector or hop metadata reached inspection")
		}
		if body, err := io.ReadAll(r.Body); err != nil || string(body) != "complete body" {
			t.Error("inspection body changed")
		}
		reply(w, 200, `{"action":"allow"}`)
	}))
	defer engine.Close()
	h := configured(t, engine.URL, true, true)
	r := incoming("PATCH", "http://site.test:8080/a%2Fb?x=1&x=2", "complete body")
	r.Header.Set("User-Agent", "security-fixture")
	for _, name := range []string{"Ip", "Uri", "Host", "Verb", "Api-Key", "User-Agent", "Http-Version", "Profile"} {
		r.Header.Add("X-Crowdsec-Appsec-"+name, "public-forged-value")
		r.Header.Add("Connection", "x-crowdsec-appsec-"+strings.ToLower(name))
	}
	r.Header.Add("Connection", "X-Hop")
	r.Header.Set("X-Hop", "public-hop-value")
	connection := slices.Clone(r.Header.Values("Connection"))
	w, called := execute(t, h, r)
	if !called || w.Code != 201 || calls.Load() != 1 || !slices.Equal(connection, r.Header.Values("Connection")) ||
		r.Header.Get("X-Crowdsec-Appsec-Api-Key") != "public-forged-value" {
		t.Fatal("metadata ownership changed the original request or repeated inspection")
	}
	t.Log("duplicate forged metadata and repeated Connection tokens cannot remove module-owned identity, scope or credentials")
}

func TestConnectionCannotHideUnsupportedBodyEncoding(t *testing.T) {
	var calls atomic.Int32
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		reply(w, 200, `{"action":"allow"}`)
	}))
	defer engine.Close()
	h := configured(t, engine.URL, true, true, func(h *Handler) { h.FailureAction = "passthrough" })
	r := incoming("POST", "http://site.test/", "uninspected compressed bytes")
	r.Header.Set("Content-Encoding", "gzip")
	r.Header.Set("Connection", "Content-Encoding")
	w, called := execute(t, h, r)
	if w.Code != 415 || called || calls.Load() != 0 || len(h.runtime.slots) != 0 {
		t.Fatal("Connection token hid compressed body or failure policy bypassed local validation")
	}
	t.Log("encoding validation precedes inspection header stripping and cannot become failure passthrough")
}

type trailerBody struct {
	reader *strings.Reader
	r      *http.Request
	reads  int
	closes int
}

func (b *trailerBody) Read(p []byte) (int, error) {
	b.reads++
	n, err := b.reader.Read(p)
	if err == io.EOF {
		b.r.Trailer.Set("X-Upload-End", "complete")
	}
	return n, err
}

func (b *trailerBody) Close() error { b.closes++; return nil }

func TestChunkedCaptureRetainsTrailersAndOriginalCloseOwnership(t *testing.T) {
	var inspections atomic.Int32
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inspections.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "complete upload" || r.ContentLength != int64(len(body)) {
			t.Error("unknown-length upload did not become a complete exact-length inspection")
		}
		reply(w, 200, `{"action":"allow"}`)
	}))
	defer engine.Close()
	h := configured(t, engine.URL, true, true)
	r := incoming("POST", "http://site.test/upload", "")
	r.ContentLength = -1
	r.Trailer = http.Header{"X-Upload-End": nil}
	body := &trailerBody{reader: strings.NewReader("complete upload"), r: r}
	r.Body = body
	called := false
	err := h.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(_ http.ResponseWriter, got *http.Request) error {
		called = true
		before := body.reads
		data, err := io.ReadAll(got.Body)
		if err != nil || string(data) != "complete upload" || got.Trailer.Get("X-Upload-End") != "complete" || body.reads != before || body.closes != 0 {
			t.Error("capture lost trailers, reread the input or closed it before the original handler")
		}
		return got.Body.Close()
	}))
	if err != nil || !called || inspections.Load() != 1 || body.closes != 1 || len(h.runtime.slots) != 0 {
		t.Fatal("complete-body replay or original Close ownership failed")
	}
	t.Log("chunked capture reaches EOF once, retains original trailers downstream and delegates Close exactly once")
}
