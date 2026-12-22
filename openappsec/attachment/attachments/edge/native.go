package main

/*
#cgo CFLAGS: -D_GNU_SOURCE -I${SRCDIR}/../../core/include/attachments
#cgo LDFLAGS: -lnano_attachment
#include <stdlib.h>
#include <string.h>
#include "nano_attachment.h"
#include "../nano_attachment/nano_initializer.h"

static int reconnect(NanoAttachment *a) {
    disconnect_communication(a);
    return restart_communication(a) == NANO_OK;
}

static nano_str_t next(char **p)
{
    size_t n = strlen(*p);
    nano_str_t value = { n, (unsigned char *)*p };
    *p += n + 1;
    return value;
}

static AttachmentVerdict send_chunk(NanoAttachment *a, HttpSessionData *session, HttpChunkType type, void *data)
{
    AttachmentData chunk = { session->session_id, type, session, data };
    AttachmentVerdictResponse response = SendDataNanoAttachment(a, &chunk);
    AttachmentVerdict verdict = response.verdict;
    FreeAttachmentResponseContent(a, session, &response);
    return verdict;
}

static int inspect_http(NanoAttachment *a, uint32_t id, char *p, size_t count, int port, size_t size)
{
    HttpMetaData meta = {0};
    HttpHeaderData entries[128];
    HttpHeaders headers = { entries, count };
    HttpRequestFilterData start = { &meta, &headers, size != 0 };
    if (count > 128 || GetCommSocket(a) < 0) return 503;
    meta.method_name = next(&p);
    meta.host = next(&p);
    meta.uri = next(&p);
    meta.client_ip = next(&p);
    meta.http_protocol = next(&p);
    meta.listening_port = port;
    meta.listening_ip = (nano_str_t){9, (unsigned char *)"127.0.0.1"};
    meta.parsed_host = meta.host;
    meta.parsed_uri = meta.uri;
    meta.parsed_uri.len = strcspn((char *)meta.uri.data, "?");
    for (size_t i = 0; i < count; ++i) {
        entries[i].key = next(&p);
        entries[i].value = next(&p);
    }
    HttpSessionData *session = InitSessionData(a, id);
    if (!session) return 503;
    AttachmentVerdict verdict = send_chunk(a, session, HTTP_REQUEST_FILTER, &start);
    // The filter itself sends REQUEST_END for bodyless requests.
    for (size_t offset = 0; offset < size && verdict == ATTACHMENT_VERDICT_INSPECT;) {
        size_t len = size - offset > 768 ? 768 : size - offset;
        nano_str_t part = {len, (unsigned char *)p + offset};
        NanoHttpBody body = { &part, 1 };
        verdict = send_chunk(a, session, HTTP_REQUEST_BODY, &body);
        offset += len;
    }
    if (size && verdict == ATTACHMENT_VERDICT_INSPECT)
        verdict = send_chunk(a, session, HTTP_REQUEST_END, NULL);
    bool failed = session->inspection_failed;
    FiniSessionData(a, session);
    if (failed || GetCommSocket(a) < 0) return 503;
    if (verdict == ATTACHMENT_VERDICT_DROP) return 403;
    // INSPECT at request end asks for response inspection.
    if (verdict == ATTACHMENT_VERDICT_ACCEPT || verdict == ATTACHMENT_VERDICT_INSPECT) return 200;
    return 503; // An authorization API cannot apply injection or delayed verdicts.
}
*/
import "C"

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
)

// Serialize sessions and maintenance on one synchronous nano worker.
func native() inspector {
	var a *C.NanoAttachment
	for a == nil {
		// 0 is the upstream HTTP registration protocol, including Kong and Envoy.
		a = C.InitNanoAttachment(0, 0, 1, 2)
		if a == nil {
			time.Sleep(time.Second)
		}
	}
	gate := make(chan struct{}, 1)
	var id uint32
	var retry time.Time
	go func() {
		for range time.Tick(15 * time.Second) {
			gate <- struct{}{}
			if retry.IsZero() {
				C.SendKeepAlive(a)
				C.SendAccumulatedMetricData(a)
			}
			<-gate
		}
	}()
	return func(r request) int {
		select {
		case gate <- struct{}{}:
		case <-time.After(time.Second):
			return 503
		}
		defer func() { <-gate }()
		if !retry.IsZero() {
			if time.Now().Before(retry) {
				return 503
			}
			if C.reconnect(a) == 0 {
				retry = time.Now().Add(time.Second)
				return 503
			}
			retry = time.Time{}
		}
		id++
		if id == 0 {
			id++
		}
		var data bytes.Buffer
		for _, s := range []string{r.method, r.host, r.uri, r.client, r.protocol} {
			data.WriteString(s)
			data.WriteByte(0)
		}
		for _, h := range r.headers {
			data.WriteString(h[0])
			data.WriteByte(0)
			data.WriteString(h[1])
			data.WriteByte(0)
		}
		data.Write(r.body)
		buf := C.CBytes(data.Bytes())
		defer C.free(buf)
		status := int(C.inspect_http(a, C.uint32_t(id), (*C.char)(buf), C.size_t(len(r.headers)), C.int(r.port), C.size_t(len(r.body))))
		if status == 503 {
			retry = time.Now().Add(time.Second)
		}
		return status
	}
}

func main() {
	addr := os.Getenv("EDGE_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:9080"
	}
	profile := os.Getenv("EDGE_PROTOCOL")
	if profile != "forward" && profile != "envoy" && profile != "gateway" {
		log.Fatal("set EDGE_PROTOCOL to forward, envoy or gateway")
	}
	var serve http.Handler
	if profile == "gateway" {
		port, err := strconv.Atoi(os.Getenv("EDGE_ORIGIN_PORT"))
		if err != nil || port < 1 || port > 65535 {
			log.Fatal("gateway requires a local EDGE_ORIGIN_PORT")
		}
		serve = gateway(port, native())
	} else {
		serve = handler(profile, native())
	}
	s := http.Server{Addr: addr, Handler: serve, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32768}
	log.Fatal(s.ListenAndServe())
}
