package vt

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNoAPIKey(t *testing.T) {
	r, err := Check(context.Background(), "", "a"+string(make([]byte, 63)))
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != VerdictUnavailable {
		t.Fatalf("want unavailable, got %s", r.Verdict)
	}
}

func TestInvalidHash(t *testing.T) {
	if _, err := Check(context.Background(), "k", "short"); err == nil {
		t.Fatal("want error for short hash")
	}
}

func makeServer(t *testing.T, status int, body any) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-apikey") != "test-key" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(status)
		if body != nil {
			json.NewEncoder(w).Encode(body)
		}
	}))
}

// Check()'s URL is hardcoded; use a thin wrapper that posts to the test server
// instead by overriding the http client through a package variable would be
// cleaner, but for v1 we just assert the easy branches that don't need a
// network call.

func TestFormatVerdicts(t *testing.T) {
	cases := []struct {
		r    *Result
		want string
	}{
		{&Result{Verdict: VerdictMalicious, Stats: Stats{Malicious: 5, Harmless: 60}, Permalink: "x"}, "MALICIOUS"},
		{&Result{Verdict: VerdictClean, Stats: Stats{Harmless: 70, Undetected: 3}}, "clean"},
		{&Result{Verdict: VerdictUnknown}, "not seen before"},
		{&Result{Verdict: VerdictUnavailable, Reason: "no API key set"}, "skipped"},
	}
	for _, c := range cases {
		got := c.r.Format()
		if !contains(got, c.want) {
			t.Errorf("Format() = %q, want to contain %q", got, c.want)
		}
	}
}

func TestIsBlocker(t *testing.T) {
	if !(&Result{Verdict: VerdictMalicious}).IsBlocker() {
		t.Fatal("malicious should block")
	}
	if !(&Result{Verdict: VerdictSuspicious}).IsBlocker() {
		t.Fatal("suspicious should block")
	}
	if (&Result{Verdict: VerdictClean}).IsBlocker() {
		t.Fatal("clean should not block")
	}
	if (&Result{Verdict: VerdictUnknown}).IsBlocker() {
		t.Fatal("unknown should not block")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
