package main

import (
	"bytes"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"
)

// Gateway API does not require external authorization filters. In this
// profile the Service targets the attachment in the application's Pod.
// Only a loopback port set by the operator can receive accepted requests.
func gateway(port int, inspect inspector) http.Handler {
	origin := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	upstream := &httputil.ReverseProxy{
		Transport: &http.Transport{ResponseHeaderTimeout: 8 * time.Second, DisableCompression: true},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host = "http", origin
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			p.Out.Host = p.In.Host
			p.SetXForwarded()
		},
	}
	slots := make(chan struct{}, 32)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		// Never derive identity or a routing destination from untrusted
		// forwarding headers. Report the immediate peer in this profile.
		peer, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || r.URL.IsAbs() || r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" || len(r.Trailer) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") || k == "Forwarded" || k == "X-Real-Ip" {
				r.Header.Del(k)
			}
		}
		r.Header.Set("X-Forwarded-For", peer)
		q, status := decode("envoy", r)
		if status == 0 {
			status = inspect(q)
		}
		log.Printf("protocol=gateway request_id=%q status=%d", r.Header.Get("X-Request-Id"), status)
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		r.Body = http.NoBody
		if len(q.body) > 0 {
			r.Body = io.NopCloser(bytes.NewReader(q.body))
		}
		r.ContentLength = int64(len(q.body))
		r.TransferEncoding = nil
		upstream.ServeHTTP(w, r)
	})
}
