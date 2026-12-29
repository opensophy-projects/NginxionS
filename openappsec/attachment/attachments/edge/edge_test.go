package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func sample(profile string, body string) *http.Request {
	path := "/check"
	if profile == "envoy" {
		path = "/p%20ath?q=1"
	}
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Host = "edge.test:8443"
	r.Header.Set("X-Forwarded-For", "192.0.2.1, 2001:db8::5")
	r.Header.Set("X-Forwarded-Method", "PATCH")
	r.Header.Set("X-Forwarded-Uri", "/p%20ath?q=1")
	r.Header.Set("X-Forwarded-Host", r.Host)
	return r
}

func TestCheck(t *testing.T) {
	for _, profile := range []string{"envoy", "forward"} {
		for _, status := range []int{200, 403, 503} {
			r := sample(profile, "a\x00b")
			w := httptest.NewRecorder()
			called := 0
			handler(profile, func(q request) int {
				called++
				method := "POST"
				if profile == "forward" {
					method = "PATCH"
				}
				if q.client != "2001:db8::5" || q.port != 8443 || q.host != "edge.test" || q.method != method || q.uri != "/p%20ath?q=1" || string(q.body) != "a\x00b" {
					t.Fatalf("%+v", q)
				}
				return status
			})(w, r)
			if w.Code != status || called != 1 {
				t.Fatalf("%s: %d calls, status %d", profile, called, w.Code)
			}
		}
	}
}

func TestRejectBeforeIPC(t *testing.T) {
	for _, tt := range []struct {
		key, val string
		status   int
	}{
		{"X-Forwarded-Host", "", 400}, {"X-Forwarded-Host", "a:99999", 400},
		{"X-Forwarded-Method", "bad method", 400}, {"X-Forwarded-For", "bad", 400},
		{"X-Forwarded-Uri", "http://other/", 400}, {"X-Forwarded-Uri", "/" + strings.Repeat("x", 3072), 414},
		{"X-Envoy-Auth-Partial-Body", "true", 413}, {"X-Large", strings.Repeat("x", 3073), 431},
	} {
		r := sample("forward", "")
		r.Header.Set(tt.key, tt.val)
		if _, code := decode("forward", r); code != tt.status {
			t.Errorf("%s: %d", tt.key, code)
		}
	}
	r := sample("forward", "")
	r.Header.Add("X-Forwarded-Host", "other")
	if _, code := decode("forward", r); code != 400 {
		t.Error("ambiguous host")
	}
	for _, profile := range []string{"forward", "envoy"} {
		for _, n := range []int{maxBody, maxBody + 1} {
			q, code := decode(profile, sample(profile, strings.Repeat("b", n)))
			if (n == maxBody && (code != 0 || len(q.body) != n)) || (n > maxBody && code != 413) {
				t.Fatalf("size=%d code=%d", n, code)
			}
		}
	}
}
