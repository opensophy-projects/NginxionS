"""One real data plane per disposable CI runner. No public listeners."""
import argparse
from collections import Counter
import http.client
import json
import subprocess
import tempfile
import time
from pathlib import Path
from shutil import copyfile

from profiles import GATEWAYS, HERE, HEADERS_ONLY, KUBE, NATIVE, ORIGIN, PODS, PROFILES, model_identity, mount, protocol, proxy


def docker(*args, check=True):
    result = subprocess.run(["docker", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT if args[0] == "logs" else subprocess.PIPE,
                            text=True, errors="replace", timeout=300)
    if check and result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    return result.stdout.strip()


def eventually(test, seconds=100):
    end = time.monotonic() + seconds
    while True:
        try:
            if test():
                return
        except (OSError, http.client.HTTPException):
            pass
        if time.monotonic() >= end:
            raise TimeoutError(test)
        time.sleep(2)


def request(path, host="edge.test", body=None):
    con = http.client.HTTPConnection("127.0.0.1", 18080, timeout=7)
    try:
        con.request("GET" if body is None else "POST", path, body=body,
                    headers={"Host": host, "Content-Type": "text/plain"})
        response = con.getresponse()
        return response.status, response.read()
    finally:
        con.close()


def expect(status, *args, send=request):
    code, data = send(*args)
    print(args[:2], "expected", status, "received", code, flush=True)
    if code != status:
        raise AssertionError((code, data[:256]))
    if code == 200:
        body = args[2] if len(args) > 2 else None
        if json.loads(data) != ["POST" if body is not None else "GET", args[0], body or ""]:
            raise AssertionError("origin did not receive the original request")
    return code


def events(logs):
    found = set()
    for line in logs().splitlines():
        try:
            data = json.loads(line).get("eventData", {})
        except (json.JSONDecodeError, AttributeError):
            continue
        if isinstance(data, dict):
            found.add(tuple(data.get(k) for k in ("httpUriPath", "httpHostName", "securityAction")))
    return found


def check_agent_config(raw=None):
    # Read what the attachments actually consume, after the first installation.
    conf = json.loads(raw if raw is not None else docker("exec", "i0-agent", "cat", "/dev/shm/cp_nano_http_attachment_conf"))
    expected = {"is_fail_open_mode_enabled": 0, "fail_open_timeout": 500, "registration_thread_timeout_msec": 3000}
    for key, value in expected.items():
        if conf.get(key) != value:
            raise AssertionError(f"agent setting {key}: expected {value}, got {conf.get(key)}")


def running_model(execute):
    model = model_identity()
    actual = execute("sha256sum", "/etc/cp/conf/waap/waap.data").split()[0]
    if actual != model["sha256"]:
        raise AssertionError(f"installed model {actual} differs from Gen-{model['generation']} {model['sha256']}")
    return model


def check_pair(bundle, baseline):
    if (bundle / "nginx").read_bytes() != (baseline / "nginx").read_bytes():
        raise ValueError("use the same NGINX binary for both probes")
    module = "lib/libngx_module.so"
    if (bundle / module).read_bytes() == (baseline / module).read_bytes():
        raise ValueError("reference and fork point to identical modules")


def compare(reference, fork):
    differences = [key for key in ("profile", "protocol", "model", "responses", "events", "origin", "outage", "recovery")
                   if reference[key] != fork[key]]
    if differences:
        raise AssertionError("upstream attachment differs in " + ", ".join(differences))


def check_outage(name, code, new_logs):
    if code in (500, 502, 503, 504):
        return
    # Envoy Gateway 1.6 has no statusOnError option. The HTTP ext_authz
    # filter maps an authorization service failure to 403 by default.
    if name == "envoy-gateway" and code == 403 and any(
            "protocol=envoy " in line and line.endswith(" status=503") for line in new_logs):
        return
    raise AssertionError(f"{name} returned HTTP {code} during agent outage")


def warmup(logs, phase="initial", send=None):
    send = send or request
    # A fail-closed attachment can also return 403 while registering. Require
    # evidence of a real policy verdict, then consecutive successful requests.
    probe = f"/ready-{phase}-" + "a" * 150
    eventually(lambda: send("/ready")[0] == 200, 150)
    eventually(lambda: send(probe)[0] == 403 and
               (probe, "edge.test", "Prevent") in events(logs))

    def stable():
        for host in ("edge.test", "watch.test", "edge.test"):
            if send("/ready", host)[0] != 200:
                return False
            time.sleep(0.5)
        return True
    eventually(stable)


def native_interruption(execute, send, logs):
    from pods import paused_handler

    with paused_handler(execute):
        status, _ = send("/i0-offline")
    if status != 403:
        raise AssertionError(f"expected native fail-close 403, got {status}")
    # Require a fresh Prevent event as well as a working origin before restart.
    warmup(logs, "resume", send)
    expect(200, "/i0-resumed", send=send)
    expect(403, "/i0-deny", send=send)
    return status


def verify(name, logs, restart=None, send=request, origin_logs=None, interrupt=None, *, execute, reference=False):
    model = running_model(execute)
    responses = []

    def check(code, *args):
        actual = expect(code, *args, send=send)
        responses.append({"path": args[0], "host": args[1] if len(args) > 1 else "edge.test",
                          "bytes": len(args[2] or "") if len(args) > 2 else 0, "status": actual})

    warmup(logs, send=send)
    check(200, "/i0-ok")
    check(403, "/i0-deny")
    check(200, "/i0-next")
    check(200, "/i0-post", "edge.test", "ok")
    checks = [("/i0-limit-" + "a" * 150, None)]
    if name not in HEADERS_ONLY:
        checks.append(("/i0-body", "b" * 2048))
    required = {("/i0-deny", "edge.test", "Prevent")}
    for path, body in checks:
        check(200, path, "watch.test", body)
        check(403, path, "edge.test", body)
        required.update({(path, "watch.test", "Detect"), (path, "edge.test", "Prevent")})
    observed = set()

    def policy_matches():
        observed.update(required & events(logs))
        return observed == required

    eventually(policy_matches, 35)
    outage = None
    # The fork enforces fail-close on an unavailable handler (issue 149).
    # This additional assertion is independent of the shared upstream probes.
    native_pause = None
    if name in NATIVE and not reference:
        native_pause = native_interruption(execute, send, logs)
    if name in GATEWAYS or name == "envoy-go":
        check(200, "/i0-query?part=1&part=2", "edge.test", "ping")
        check(200, "/i0-boundary", "watch.test", "x" * 65536)
        check(413, "/i0-oversize", "watch.test", "x" * 65537)
    if name in GATEWAYS:
        outage = interrupt()
        # Prove recovery and a fresh policy decision in the same Pod before
        # rolling the Deployment. A replacement Pod must not hide a dead IPC link.
        warmup(logs, "resume", send)
        check(200, "/i0-resumed")
        check(403, "/i0-deny")
    # A status page generated by a broken upstream must never count as a block.
    if restart:
        restart()
        warmup(logs, "restart", send)
    elif name not in NATIVE:
        previous = len(docker("logs", "i0-edge").splitlines())
        docker("pause", "i0-agent")
        try:
            code, _ = send("/i0-offline")
            outage = code
            print("agent paused", code, flush=True)
            check_outage(name, code, docker("logs", "i0-edge").splitlines()[previous:])
        finally:
            docker("unpause", "i0-agent")
        eventually(lambda: send("/reconnect")[0] == 200)
    else:
        docker("restart", "-t", "2", "i0-proxy")
        warmup(logs, "restart", send)
    check(403, "/i0-deny")
    check(200, "/i0-after")
    origin = origin_logs() if origin_logs else docker("logs", "i0-app")
    # Keep the extra probe outside the shared upstream comparison, but count
    # every origin hit, including delayed duplicates after the proxy restart.
    recovery_rows = [{"path": "/i0-resumed", "status": 200}] if native_pause else []
    counts = origin_counts(responses + recovery_rows, origin)
    resumed_hits = counts.pop("/i0-resumed") if native_pause else None
    if running_model(execute) != model:
        raise AssertionError("model changed during verification")
    return {"profile": name, "native_pause": native_pause, "native_resumed_hits": resumed_hits,
            "model": model, "protocol": protocol(name), "responses": responses, "origin": counts,
            "events": sorted(observed), "outage": outage,
            "recovery": "rollout" if restart else "proxy-restart" if name in NATIVE else "ipc"}


def origin_counts(responses, origin):
    expected = Counter(row["path"] for row in responses if row["status"] == 200)
    paths = {row["path"] for row in responses} | {"/i0-offline"}
    seen = Counter()
    for line in origin.splitlines():
        if line.startswith("["):
            _, path, _ = json.loads(line)
            if path in paths:
                seen[path] += 1
    if expected != seen:
        raise AssertionError(f"origin request mismatch: missing {expected - seen}, unexpected {seen - expected}")
    return {path: seen[path] for path in sorted(paths)}


def run_pod(name, opts):
    import cluster
    import pods
    ip = docker("inspect", "-f", "{{.NetworkSettings.Networks.kind.IPAddress}}", "i0-app")
    ns, target, port = pods.install(name, ip, opts.bundle.resolve())
    forward = None

    def kube(*args):
        return cluster.kubectl("-n", ns, *args)

    def logs():
        return kube("logs", target, "-c", "appsec", "--tail=-1")

    def connect():
        nonlocal forward
        forward = subprocess.Popen(["kubectl", "--context", cluster.CONTEXT, "-n", ns, "port-forward",
                                    "--address=127.0.0.1", target, f"18080:{port}"])
        eventually(lambda: "Web AppSec Policy Loaded Successfully" in logs(), 180)
        check_agent_config(kube("exec", target, "-c", "appsec", "--", "cat",
                                "/dev/shm/cp_nano_http_attachment_conf"))

    def restart():
        forward.terminate()
        forward.wait(timeout=10)
        (opts.logs / "before-restart.log").write_text(logs())
        if target.startswith("deployment/"):
            kube("rollout", "restart", target)
            kube("rollout", "status", target, "--timeout=240s")
        else:
            kube("delete", target, "--wait=true")
            cluster.kubectl("apply", "-f", "-", data=json.dumps(pods.gateway_pod(name)))
            kube("wait", "--for=condition=Ready", target, "--timeout=240s")
        connect()

    try:
        connect()
        return verify(name, logs, restart, execute=lambda *args: kube("exec", target, "-c", "appsec", "--", *args))
    finally:
        if forward:
            forward.terminate()
            forward.wait(timeout=10)
        (opts.logs / "pod.log").write_text(kube("logs", target, "--all-containers=true"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("--bundle", type=Path, default=Path("plugins"))
    parser.add_argument("--reference-bundle", type=Path)
    parser.add_argument("--logs", type=Path, default=Path("logs"))
    opts = parser.parse_args()
    report = opts.logs / "result.json"
    report.unlink(missing_ok=True)
    if opts.reference_bundle and opts.profile != "nginx-native":
        parser.error("--reference-bundle requires nginx-native")
    if opts.reference_bundle:
        check_pair(opts.bundle, opts.reference_bundle)
    result = run(opts)
    if opts.reference_bundle:
        from upstream import I0
        baseline = argparse.Namespace(profile=opts.profile, bundle=opts.reference_bundle, logs=opts.logs / "reference")
        reference = run(baseline, reference=True)
        (baseline.logs / "result.json").write_text(json.dumps(reference, indent=2) + "\n")
        # Retain both observations for diagnosis even if the comparison fails.
        report.write_text(json.dumps(result, indent=2) + "\n")
        compare(reference, result)
        result["reference"] = I0["attachment"]
    report.write_text(json.dumps(result, indent=2) + "\n")


def run(opts, *, reference=False):
    name = opts.profile
    network = "kind" if name in (*KUBE, *PODS) else "i0"
    containers = []
    forward = None
    opts.logs.mkdir(parents=True, exist_ok=True)

    if name in GATEWAYS:
        import gateway
        return gateway.run(name, opts.logs, verify, eventually, check_agent_config)

    def start(label, *args):
        container = "i0-" + label
        net = ["--network", "none"] if label == "agent" else ["--network", network, "--network-alias", label]
        cid = docker("run", "-d", "--name", container, *net, *args)
        containers.append((container, cid))

    with tempfile.TemporaryDirectory() as tmp:
        if network == "i0":
            docker("network", "create", network)
        try:
            for file in ("local_policy.yaml", "nginxions-agent.env"):
                copyfile(HERE / file, Path(tmp) / file)
            if name in NATIVE:
                # The native filters report the actual listener, HTTP auth the original public port.
                policy = Path(tmp) / "local_policy.yaml"
                policy.write_text(policy.read_text().replace('"watch.test"', '"watch.test:8080"'))
            start("app", *mount("app.py", "/app.py"), "-e", "BIND=0.0.0.0", ORIGIN, "python", "/app.py")
            if name in PODS:
                return run_pod(name, opts)
            start("agent", "--user", "0:0", "--ipc", "shareable", "-e", "autoPolicyLoad=true",
                  "-e", "OPENAPPSEC_NANO_AGENT=TRUE", "-v", f"{tmp}:/ext/appsec",
                  "--entrypoint", "/nginxions-entry.sh", "i0-agent:local", "--hybrid-mode")
            # On a fresh installation the first attachment starts the transaction handler.
            socket = "/dev/shm/check-point/cp-nano-attachment-registration"
            eventually(lambda: socket in docker("exec", "i0-agent", "ls", socket, check=False), 150)
            if name not in NATIVE:
                start("edge", "--ipc", "container:i0-agent", "-e", "EDGE_LISTEN=:9080",
                      "-e", f"EDGE_PROTOCOL={protocol(name)}", "i0-edge:local")
            if name in KUBE:
                from cluster import install
                ips = {k: docker("inspect", "-f", "{{.NetworkSettings.Networks.kind.IPAddress}}",
                                 "i0-" + k) for k in ("app", "edge")}
                forward = install(name, ips)
            else:
                start("proxy", "-p", "127.0.0.1:18080:8080", *proxy(name, opts.bundle.resolve()))
            def policy_loaded():
                if name not in KUBE:
                    state = docker("inspect", "-f", "{{.State.Status}}", "i0-proxy")
                    if state != "running":
                        raise RuntimeError(f"{name} exited before policy load ({state})")
                return "Web AppSec Policy Loaded Successfully" in docker("logs", "i0-agent")

            eventually(policy_loaded, 150)
            check_agent_config()
            return verify(name, lambda: docker("logs", "i0-agent"), reference=reference,
                          execute=lambda *args: docker("exec", "i0-agent", *args))
        finally:
            if forward:
                forward.terminate()
                forward.wait(timeout=10)
            for label, cid in reversed(containers):
                logs = docker("logs", cid, check=False)
                (opts.logs / (label + ".log")).write_text(logs)
                print(label, logs[-900:])
                docker("rm", "-f", cid, check=False)
            if network == "i0":
                docker("network", "rm", network, check=False)


if __name__ == "__main__":
    main()
