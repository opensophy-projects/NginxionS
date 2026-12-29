// The listener must be reachable only from its trusted proxy. It never dials
// the application: the ingress retains routing, TLS and request ownership.
package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const maxBody = 65536

type request struct {
	method, host, uri, client, protocol string
	port                                int
	headers                             [][2]string
	body                                []byte
}
type inspector func(request) int

func handler(profile string, inspect inspector) http.HandlerFunc {
	slots := make(chan struct{}, 32)
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		q, status := decode(profile, r)
		if status == 0 {
			status = inspect(q)
		}
		log.Printf("protocol=%s request_id=%q status=%d", profile, r.Header.Get("X-Request-Id"), status)
		w.WriteHeader(status)
	}
}

func decode(profile string, r *http.Request) (request, int) {
	q := request{method: r.Method, host: r.Host, uri: r.RequestURI, protocol: r.Proto, port: 80}
	if profile == "forward" {
		if r.URL.Path != "/check" {
			return q, 404
		}
		for _, k := range []string{"X-Forwarded-Method", "X-Forwarded-Host", "X-Forwarded-Uri"} {
			if len(r.Header.Values(k)) != 1 {
				return q, 400
			}
		}
		q.method = r.Header.Get("X-Forwarded-Method")
		q.host = r.Header.Get("X-Forwarded-Host")
		q.uri = r.Header.Get("X-Forwarded-Uri")
	} else if profile != "envoy" {
		return q, 400
	}
	// Only the last hop appended by the trusted ingress identifies its peer.
	chain := r.Header.Values("X-Forwarded-For")
	if len(chain) == 0 {
		return q, 400
	}
	hops := strings.Split(chain[len(chain)-1], ",")
	ip := net.ParseIP(strings.TrimSpace(hops[len(hops)-1]))
	if ip == nil {
		return q, 400
	}
	q.client = ip.String()
	if r.Header.Get("X-Forwarded-Proto") == "https" {
		q.port = 443
	}
	if _, err := url.ParseRequestURI(q.uri); err != nil || !strings.HasPrefix(q.uri, "/") || q.method == "" || strings.ContainsAny(q.method, " \t\r\n\x00") {
		return q, 400
	}
	if len(q.uri) > 3072 || len(q.method) > 32 || len(q.host) > 255 {
		return q, 414
	}
	if q.host == "" || strings.ContainsAny(q.host, " /?#@,\t\r\n\x00") {
		return q, 400
	}
	q.headers = append(q.headers, [2]string{"host", q.host})
	if h, p, err := net.SplitHostPort(q.host); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || h == "" {
			return q, 400
		}
		q.host = h
		q.port = n
	} else if strings.Contains(q.host, ":") && net.ParseIP(strings.Trim(q.host, "[]")) == nil {
		return q, 400
	}
	if r.Header.Get("X-Envoy-Auth-Partial-Body") == "true" {
		return q, 413
	}
	for k, values := range r.Header {
		switch k {
		case "Content-Length", "Connection", "Transfer-Encoding", "X-Forwarded-Method", "X-Forwarded-Uri", "X-Forwarded-Host", "X-Forwarded-For":
			continue
		}
		for _, v := range values {
			if len(k)+len(v) > 3072 || len(q.headers) >= 127 {
				return q, 431
			}
			q.headers = append(q.headers, [2]string{strings.ToLower(k), v})
		}
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return q, 400
	}
	if len(b) > maxBody {
		return q, 413
	}
	q.body = b
	if len(b) > 0 {
		q.headers = append(q.headers, [2]string{"content-length", strconv.Itoa(len(b))})
	}
	return q, 0
}
