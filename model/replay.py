#!/usr/bin/env python3
"""Sends the requests of samples.jsonl (model/datasets.py) through the stack and writes the verdict of each.

Every request carries:
  X-Nginxions-Sample   its id: the feature dump of the agent (openappsec/agent, NginxionS) names the request by it;
  X-Forwarded-For  an address of its session: the requests of one browsing session or of one list of a fuzzer come
                   from one source, one after another, over one keep-alive connection. The agent keeps the
                   behavior of a client (waap_clib/BehaviorWindow.cc) and its reputation per source: a fuzzer is
                   a source that asks for many paths, many values, and gets many 404, not a set of unrelated
                   requests.
Blocked = 403 (the block page of open-appsec), as in the WAF Comparison Project.

Sessions are sent whole: a thread takes a session and sends all of its requests before the next one, so the agent
sees the behavior of a client (the window of the behavior is shared by the workers of nginx, so the session is
one client even when the block page closes the connection and the next request lands on another worker). A
connection that the server closes (keepalive_requests) is reopened with the same source.

  python3 model/replay.py --samples samples.jsonl --target http://127.0.0.1:80 --host train.local --out verdicts.jsonl
"""

import argparse
import hashlib
import http.client
import json
import queue
import random
import sys
import threading
import time
import urllib.parse

# set by the client itself; the other headers of a sample go as they are (the agent scans them too)
SKIP = {"host", "content-length", "connection", "transfer-encoding", "x-forwarded-for", "x-nginxions-sample"}
# like requests: characters a URL may carry as they are, everything else is percent-encoded
SAFE = "!#$%&'()*+,/:;=?@[]~"
# the model weighs the length of a value in buckets (len_16_ ... len_160_ and up), so a payload of megabytes
# teaches it nothing that a shorter one does not, while the real agent scans every byte of it: a few of them at
# once starve the hosted runner of CPU and memory, and it loses its connection to the server. The beginning of
# the payload is sent; the attack stays an attack for the agent.
MAX_BODY = 8192
MAX_PATH = 4096


def source_ip(session, salt=""):
    """the address of a session: the same on every run, different for every session (sha256 of its name). The salt
    gives a run of its own addresses: the second run of the same set must not meet the behavior and the reputation
    the first one left on the sources of the sessions"""
    digest = hashlib.sha256((salt + "\x1f" + session).encode("utf-8")).digest()
    return f"11.{digest[0]}.{digest[1]}.{max(digest[2], 1)}"


def path_of(url):
    if url.startswith(("http://", "https://")):
        parts = urllib.parse.urlsplit(url)
        url = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
    if not url.startswith("/"):
        url = "/" + url
    return urllib.parse.quote(url, safe=SAFE)


def latin1(value):
    try:
        value.encode("latin-1")
        return value
    except UnicodeEncodeError:
        return value.encode("utf-8").decode("latin-1")


class Client:
    def __init__(self, target, timeout):
        parts = urllib.parse.urlsplit(target)
        self.https = parts.scheme == "https"
        self.host = parts.hostname
        self.port = parts.port or (443 if self.https else 80)
        self.timeout = timeout
        self.conn = None

    def connect(self):
        cls = http.client.HTTPSConnection if self.https else http.client.HTTPConnection
        self.conn = cls(self.host, self.port, timeout=self.timeout)

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def send(self, sample, host, source):
        body = (sample.get("data") or "")[:MAX_BODY]
        body = body.encode("utf-8", "surrogatepass") if body else None
        headers = [("X-Nginxions-Sample", sample["id"]), ("Host", host), ("X-Forwarded-For", source)]
        headers += [(k, latin1(v)) for k, v in sample["headers"].items() if k.lower() not in SKIP]
        for attempt in range(3):
            try:
                if self.conn is None:
                    self.connect()
                self.conn.putrequest(sample["method"], path_of(sample["url"])[:MAX_PATH], skip_host=True,
                                     skip_accept_encoding=True)
                for k, v in headers:
                    self.conn.putheader(k, v)
                if body is not None:
                    self.conn.putheader("Content-Length", str(len(body)))
                self.conn.endheaders(body)
                res = self.conn.getresponse()
                res.read()
                if res.getheader("connection", "").lower() == "close":
                    self.conn.close()
                    self.conn = None
                return res.status
            except (OSError, http.client.HTTPException) as err:
                if self.conn is not None:
                    self.conn.close()
                self.conn = None
                if attempt == 2:
                    print(f"{sample['id']}: {err}", file=sys.stderr)
                    return 0
                time.sleep(0.2 * (attempt + 1))
        return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--samples", required=True)
    ap.add_argument("--split", choices=["all", "train", "test"], default="all")
    ap.add_argument("--target", default="http://127.0.0.1:80")
    ap.add_argument("--host", default="train.local")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--salt", default="",
                    help="the addresses of the sessions of this run: a second run of the same set with a salt has "
                         "sources of its own (the behavior and the reputation of the first run do not reach it)")
    ap.add_argument("--timeout", type=float, default=30)
    ap.add_argument("--out", required=True)
    ap.add_argument("--timings",
                    help="JSONL of the time of every request (model/perf.py): what the run of the load measures")
    args = ap.parse_args(argv)

    # the requests of a session in the order of the set: the same order on every run (the split keeps it)
    sessions = {}
    for line in open(args.samples, encoding="utf-8"):
        s = json.loads(line)
        if args.split == "all" or s["split"] == args.split:
            sessions.setdefault(s.get("session") or s["group"], []).append(s)

    # the threads take the sessions in a random order, the longest first: a list of 50 000 payloads must not
    # start when the other threads are done (the tail of the run would be one connection)
    items = list(sessions.items())
    random.Random(7).shuffle(items)
    items.sort(key=lambda item: -len(item[1]))
    jobs = queue.Queue()
    for session, samples in items:
        jobs.put((session, samples))
    total = sum(len(samples) for _, samples in items)

    lock = threading.Lock()
    done = [0]
    started = time.monotonic()
    out = open(args.out, "w", encoding="utf-8")
    timings = open(args.timings, "w", encoding="utf-8") if args.timings else None

    def worker():
        client = Client(args.target, args.timeout)
        while True:
            try:
                session, samples = jobs.get_nowait()
            except queue.Empty:
                return
            source = source_ip(session, args.salt)
            for s in samples:
                began = time.perf_counter()
                status = client.send(s, args.host, source)
                elapsed = time.perf_counter() - began
                line = json.dumps({"id": s["id"], "status": status, "blocked": status == 403}) + "\n"
                timing = json.dumps({"ms": round(elapsed * 1000, 3),
                                     "t": round(time.monotonic() - started, 3),
                                     "status": status}) + "\n" if timings else None
                with lock:
                    out.write(line)
                    if timings:
                        timings.write(timing)
                    done[0] += 1
                    if done[0] % 10000 == 0:
                        rate = done[0] / (time.monotonic() - started)
                        print(f"{done[0]}/{total} ({rate:.0f}/s)", file=sys.stderr, flush=True)
            # the next session starts on a connection of its own (another worker of nginx is possible)
            client.close()

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(args.workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    out.close()
    if timings:
        timings.close()
    failed = 0
    with open(args.out, encoding="utf-8") as f:
        failed = sum(1 for line in f if json.loads(line)["status"] == 0)
    print(f"sent {total} in {time.monotonic() - started:.0f}s, no answer: {failed}", file=sys.stderr)
    # a stack that stopped answering is not a measurement
    if failed > max(10, total // 1000):
        sys.exit(1)


if __name__ == "__main__":
    main()
