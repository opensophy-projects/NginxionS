package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGatewayOrigin(t *testing.T) {
	var visits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visits.Add(1)
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.Host != "edge.test" || r.RequestURI != "/a%20b?v=1&v=2" || string(body) != "ok" ||
			r.Header.Get("X-Forwarded-For") != "192.0.2.1" || r.Header.Get("X-Real-Ip") != "" {
			t.Errorf("wrong origin request: %s %s %s %q %v", r.Method, r.Host, r.RequestURI, body, r.Header)
		}
		w.WriteHeader(201)
	}))
	defer origin.Close()
	for _, code := range []int{403, 503, 413, 201} {
		body := "ok"
		if code == 413 {
			body = strings.Repeat("x", maxBody+1)
		}
		r := httptest.NewRequest("POST", "/a%20b?v=1&v=2", strings.NewReader(body))
		r.Host = "edge.test"
		r.Header.Set("X-Forwarded-For", "192.0.2.55")
		r.Header.Set("X-Real-IP", "192.0.2.55")
		w := httptest.NewRecorder()
		gateway(origin.Listener.Addr().(*net.TCPAddr).Port, func(q request) int {
			if code == 413 || q.host != r.Host || q.client != "192.0.2.1" || string(q.body) != "ok" || q.uri != r.RequestURI {
				t.Error("wrong inspection")
			}
			if code == 201 {
				return 200
			}
			return code
		}).ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("expected %d got %d", code, w.Code)
		}
	}
	if visits.Load() != 1 {
		t.Fatalf("%d origin visits", visits.Load())
	}
}
