"""One systemd-activated Unix connection. The project is supplied by the host unit."""
import fcntl
import http.client
import json
import os
import re
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlencode, urlsplit

PROJECT = "com.docker.compose.project"
SERVICE = "com.docker.compose.service"
MANAGED = "nginxions.managed"
SERVICES = {"nginxions", "openappsec", "crowdsec", "postgres", "clamav"}
POLICY = "/tmp/local_appsec.policy"
MAX_RESPONSE = 8 * 1024 * 1024


class Denied(Exception):
    pass


class Limited(Exception):
    pass


class Engine(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(15)
        self.sock.connect("/var/run/docker.sock")


def engine(method, path, limit=MAX_RESPONSE):
    conn = Engine("docker")
    try:
        conn.request(method, path)
        response = conn.getresponse()
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Docker response too large")
        return response.status, response.getheader("X-Docker-Container-Path-Stat"), data
    finally:
        conn.close()


def json_result(value):
    return 200, None, json.dumps(value).encode()


def reserve(project, service):
    # The container has only a read-only mount of the root-owned directory.
    path = "/run/nginxions-broker/" + project + "/limit-" + service
    with open(path, "a+", encoding="ascii") as state:
        fcntl.flock(state, fcntl.LOCK_EX)
        state.seek(0)
        last = state.read()
        now = time.monotonic()
        if last and now - float(last) < 10:
            raise Limited()
        state.seek(0)
        state.truncate()
        state.write(str(now))
        state.flush()


def summary(row):
    labels = row.get("Labels") or {}
    fields = ("Id", "Names", "Image", "State", "Status", "Created", "Ports")
    networks = row.get("NetworkSettings", {}).get("Networks", {})
    return {
        **{key: row.get(key) for key in fields},
        "Labels": {key: labels[key] for key in (PROJECT, SERVICE, MANAGED, "org.opencontainers.image.version") if key in labels},
        "HostConfig": {"NetworkMode": row.get("HostConfig", {}).get("NetworkMode")},
        "NetworkSettings": {"Networks": {name: {"IPAddress": net.get("IPAddress")} for name, net in networks.items()}},
    }


def dispatch(project, method, target, call=engine, throttle=reserve):
    url = urlsplit(target)
    if url.scheme or url.netloc or url.fragment or not target.startswith("/") or target.startswith("//"):
        raise Denied()
    query = parse_qs(url.query, keep_blank_values=True, strict_parsing=True)
    if method == "GET" and target == "/healthz":
        status, _, data = call("GET", "/_ping")
        if status != 200 or data.strip() != b"OK":
            raise ValueError("Docker unavailable")
        return json_result({"status": "OK"})
    listing = method == "GET" and url.path == "/containers/json"
    match = re.fullmatch(r"/containers/([0-9a-f]{12}|[0-9a-f]{64})/(json|archive|logs|restart|kill)", url.path)
    if not listing and not match:
        raise Denied()
    status, _, data = call("GET", "/containers/json?all=true")
    if status != 200:
        raise ValueError("inventory unavailable")
    rows = json.loads(data)
    local = [r for r in rows if (r.get("Labels") or {}).get(PROJECT) == project]
    managed = [r for r in local if r["Labels"].get(MANAGED) == "true" and r["Labels"].get(SERVICE) in SERVICES]
    if listing:
        if query:
            if set(query) != {"all", "filters"} or query["all"] != ["true"] or len(query["filters"]) != 1:
                raise Denied()
            return json_result([summary(r) for r in managed])
        networks = {n for r in managed if r["Labels"][SERVICE] == "openappsec" for n in r["NetworkSettings"]["Networks"]}
        visible = []
        for r in rows:
            attached = r.get("NetworkSettings", {}).get("Networks") or {}
            shared = networks.intersection(attached)
            if r.get("State") != "running" or not shared:
                continue
            item = summary(r)
            if item["Labels"].get(PROJECT) != project:
                # The discovery UI only needs addresses on the networks nginx can reach.
                item["NetworkSettings"]["Networks"] = {n: item["NetworkSettings"]["Networks"][n] for n in shared}
                item.pop("HostConfig", None)
                item.pop("Id", None)
                item["Labels"] = {}
            visible.append(item)
        return json_result(visible)
    ident, action = match.groups()
    if action == "json" and method == "GET" and not query:
        if len(ident) == 12 and any(r["Id"].startswith(ident) and r["Labels"].get(SERVICE) == "control" for r in local):
            return json_result({"Config": {"Labels": {PROJECT: project}}})
    row = next((r for r in managed if r["Id"] == ident), None)
    if not row:
        raise Denied()
    service = row["Labels"][SERVICE]
    path = "/containers/" + ident + "/"
    if (method, action) == ("GET", "json") and not query:
        status, _, data = call("GET", path + "json")
        if status != 200:
            raise ValueError("inspect unavailable")
        info = json.loads(data)
        state = info["State"]
        safe = {k: state.get(k) for k in ("StartedAt", "FinishedAt", "ExitCode", "Error")}
        safe["Health"] = {"Status": state["Health"]["Status"]} if state.get("Health") else None
        return json_result({"State": safe, "RestartCount": info.get("RestartCount", 0)})
    if method in ("GET", "HEAD") and action == "archive" and service == "openappsec" and query == {"path": [POLICY]}:
        return call(method, path + "archive?" + urlencode({"path": POLICY}), 32 * 1024 * 1024 + 65536)
    if (method, action) == ("GET", "logs") and set(query) <= {"stdout", "stderr", "timestamps", "tail", "since"}:
        if any(query.get(k) != ["1"] for k in ("stdout", "stderr", "timestamps")):
            raise Denied()
        for key in ("tail", "since"):
            values = query.get(key, ["0"])
            if len(values) != 1 or not re.fullmatch(r"[0-9]{1,16}", values[0]):
                raise Denied()
        if "tail" not in query or not 1 <= int(query["tail"][0]) <= 5000:
            raise Denied()
        return call(method, path + "logs?" + urlencode(query, doseq=True))
    if method == "POST":
        if action == "restart" and query == {"t": ["10"]}:
            command = "restart?t=10"
        elif action == "kill" and service == "crowdsec" and query == {"signal": ["SIGHUP"]}:
            command = "kill?signal=SIGHUP"
        else:
            raise Denied()
        throttle(project, service)
        result = call(method, path + command)
        print(project, service, command, result[0], file=sys.stderr, flush=True)
        return result
    raise Denied()


class Handler(BaseHTTPRequestHandler):
    def handle_one(self):
        try:
            if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") != "0":
                raise Denied()
            status, stat, data = dispatch(self.server, self.command, self.path)
        except (Denied, Limited, ValueError, OSError, http.client.HTTPException) as exc:
            status = 403 if isinstance(exc, Denied) else 429 if isinstance(exc, Limited) else 502
            stat, data = None, b'{"error":"broker request declined or unavailable"}'
        self.send_response(status)
        if stat:
            self.send_header("X-Docker-Container-Path-Stat", stat)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_HEAD = do_POST = handle_one

    def address_string(self):
        return "local"


if __name__ == "__main__":
    project = sys.argv[1]
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        sys.exit("Invalid Compose project")
    with socket.socket(fileno=0) as client:
        client.settimeout(20)
        Handler(client, ("local", 0), project)
