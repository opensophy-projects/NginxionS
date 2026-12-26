"""One inventory for builds, installation and the fail-fast-disabled matrix."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
NGINX = "docker.io/library/nginx:1.28.1-alpine@sha256:26bd4e6d51ae79a41ccb4d6e379be19fca8f7e34f6cb6e3fb7a140da2f73d6f3"
KONG = "docker.io/library/kong:3.9.1@sha256:9f749b03265c67476119cbaae3966bb61beb3c1e474d9ba5aa2c1d6d4c28a66f"
# forward-auth must buffer the original body for reuse by the application.
APISIX = "docker.io/apache/apisix:3.16.0-debian@sha256:c39e7fef1056790737ab8c56d821fb8c0b0f222400949f1c8d56ff2b4590a346"
ENVOY = "docker.io/envoyproxy/envoy:v1.36.2@sha256:6a52be0cfec632bf31fe3197db078f0b3ea039a5a6d9edf2779abcbe34d81e20"
SWAG = "docker.io/linuxserver/swag:latest@sha256:e54436100d75ad504898c242d891947b7b88fd480291118356da6a7e4bbb6bf4"
TRAEFIK = "docker.io/library/traefik:v3.6.13@sha256:6f4b3a3b43d82dd33ed740cc3d6b85ccae4c311b77f114e6c55c98d5dbf9b1b1"
ORIGIN = "docker.io/library/python:3.13-alpine@sha256:8f4d8ec8d5b2dfa4e337d6d8daf296a1f71203635ba2a1986873e3f617ec8391"
CONTRIB = "docker.io/envoyproxy/envoy:contrib-v1.36.2@sha256:0324838d3d97f980b5208eb55a62aed6b4914edf800bb6021b284dde96a3b3e0"
DEBIAN = "docker.io/library/debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b"
NGINX_FAMILY = {"nginx": NGINX, "swag": SWAG}
KUBE = {"ingress-nginx": "v1.14.1", "istio": "1.28.2", "envoy-gateway": "v1.6.1"}
IMAGES = {**NGINX_FAMILY, "nginx-native": DEBIAN, "traefik": TRAEFIK, "envoy": ENVOY, "envoy-go": CONTRIB,
          "kong": KONG, "kong-lua": KONG, "apisix": APISIX}
PODS = ("ingress-nginx-native", "traefik-ingress", "kong-k8s", "apisix-k8s")
MUSL = {"nginx-musl": "1.28.1", "swag-native": "1.30.9", "ingress-nginx-native": "1.27.1"}
IMAGES.update({"nginx-musl": NGINX, "swag-native": SWAG})
GATEWAYS = {"gateway-envoy": "eg", "gateway-kgateway": "kgateway", "gateway-nginx": "nginx",
            "gateway-cilium": "cilium", "gateway-istio": "istio", "gateway-traefik": "traefik",
            "gateway-kong": "kong"}
PROFILES = [*IMAGES, *KUBE, *PODS, *GATEWAYS]
NATIVE = {"nginx-native", *MUSL, "kong-lua", "envoy-go", "kong-k8s"}
HEADERS_ONLY = {*NGINX_FAMILY, "ingress-nginx"}


ROOT = HERE.parents[1]
GENERATION = 3
CARDS = ROOT / "training/generations"
BUILTIN = ROOT / "openappsec/agent/components/security_apps/waap/resources/waap.data"


def model_identity(cards=CARDS, builtin=BUILTIN):
    """The V3.0 format is shared between generations. Identify the actual bytes."""
    directory = cards / f"gen-{GENERATION}"
    card = json.loads((directory / "model-card.json").read_text())
    if card["generation"] != GENERATION:
        raise ValueError("wrong model generation")
    if card["gate"]["passed"] is not True:
        raise ValueError("model card does not confirm a passed training gate")
    for path in (directory / "waap.data", builtin):
        if hashlib.sha256(path.read_bytes()).hexdigest() != card["sha256"]:
            raise ValueError(f"{path} differs from Gen-{GENERATION} card")
    if json.loads(builtin.read_bytes())["model_version"] != card["train_name"]:
        raise ValueError("training name differs from embedded model")
    return {"generation": GENERATION, "sha256": card["sha256"], "training": card["train_name"]}


def protocol(name):
    if name in GATEWAYS:
        return "gateway"
    if name in NATIVE:
        return "native"
    return "envoy" if name in ("envoy", "istio", "envoy-gateway") else "forward"


def mount(file, target):
    return ["-v", f"{HERE / file}:{target}:ro"]


def library_path(name):
    # Keep each proxy's own C++ runtime and Kong's bundled ada library.
    path = "/opt/appsec/lib"
    if name == "nginx-native":
        return path + ":/opt/appsec/debian"
    if name in ("kong-lua", "kong-k8s"):
        return path + ":/usr/local/openresty/luajit/lib:/usr/local/lib:/usr/local/kong/lib"
    return path


def proxy(name, bundle):
    """Return docker run arguments for the selected data plane, listening on 8080."""
    image = IMAGES[name]
    if name in NGINX_FAMILY:
        return ["--user", "1000:0", *mount("nginx.conf", "/tmp/i0.conf"), "--entrypoint", "/usr/sbin/nginx", image,
                "-e", "stderr", "-c", "/tmp/i0.conf"]
    if name == "traefik":
        return [*mount("forward-auth.yml", "/etc/i0.yml"), image, "--global.checknewversion=false",
                "--entrypoints.web.address=:8080", "--providers.file.filename=/etc/i0.yml"]
    if name == "apisix":
        return ["-e", "APISIX_STAND_ALONE=true", *mount("apisix-config.yaml", "/usr/local/apisix/conf/config.yaml"),
                *mount("apisix.yaml", "/usr/local/apisix/conf/apisix.yaml"), image]
    args = []
    if name in NATIVE:
        args = ["--ipc", "container:i0-agent", "-v", f"{bundle}:/opt/appsec:ro",
                "--user", "1000:0"]
        if name in MUSL:
            return [*args, "-v", f"{bundle}/musl/{MUSL[name]}:/opt/appsec/lib:ro",
                    *mount("nginx-native.conf", "/tmp/i0.conf"), "--entrypoint", "/usr/sbin/nginx",
                    image, "-e", "stderr", "-p", "/tmp", "-c", "/tmp/i0.conf"]
        args.extend(["-e", "LD_LIBRARY_PATH=" + library_path(name)])
    if name == "nginx-native":
        return [*args, *mount("nginx-native.conf", "/tmp/i0.conf"), image,
                "/opt/appsec/nginx", "-e", "stderr", "-p", "/tmp", "-c", "/tmp/i0.conf"]
    if name.startswith("envoy"):
        if name in NATIVE:
            args.extend(["-e", "CONCURRENCY_CALC=custom", "-e", "CONCURRENCY_NUMBER=1"])
        conf = "envoy-native.yaml" if name in NATIVE else "envoy.yaml"
        return [*args, *mount(conf, "/etc/i0.yaml"), "--entrypoint", "/usr/local/bin/envoy",
                image, "-c", "/etc/i0.yaml", "--concurrency", "1"]
    if name.startswith("kong"):
        if name in NATIVE:
            plugin = "open-appsec-waf-kong-plugin"
            conf = "kong.yaml"
            args.extend(["-e", "KONG_LUA_PACKAGE_PATH=/opt/appsec/share/lua/5.1/?.lua;;",
                         "-e", "KONG_LUA_PACKAGE_CPATH=/opt/appsec/lib/lua/5.1/?.so;/usr/local/kong/lib/?.so;;"])
        else:
            plugin = "appsec-edge"
            conf = "kong-http.yaml"
            for file in ("handler.lua", "schema.lua"):
                args.extend(mount(file, f"/usr/local/share/lua/5.1/kong/plugins/{plugin}/{file}"))
        return [*args, *mount(conf, "/tmp/i0.yaml"), "-e", "KONG_DATABASE=off",
                "-e", "KONG_DECLARATIVE_CONFIG=/tmp/i0.yaml", "-e", "KONG_PREFIX=/tmp/i0",
                "-e", "KONG_PROXY_LISTEN=0.0.0.0:8080", "-e", "KONG_ADMIN_LISTEN=off",
                "-e", "KONG_NGINX_WORKER_PROCESSES=1", "-e", f"KONG_PLUGINS=bundled,{plugin}", image]
    raise ValueError(name)


KONG_PLUGIN = "share/lua/5.1/kong/plugins/open-appsec-waf-kong-plugin"
REQUIRED_PLUGINS = ("nginx", "debian/libstdc++.so.6", "lib/libngx_module.so", "lib/libnano_attachment.so",
                    "envoy/1.36/libenvoy_attachment.so", "lib/lua/5.1/lua_attachment_wrapper.so",
                    f"{KONG_PLUGIN}/schema.lua", f"{KONG_PLUGIN}/handler.lua")


def check_bundle(bundle):
    """Check permissions for a container UID unrelated to the build runner."""
    if (bundle / "lib/libstdc++.so.6").exists():
        raise ValueError("Debian libstdc++ would shadow Envoy and Kong runtimes")
    for name in REQUIRED_PLUGINS:
        if not (bundle / name).is_file():
            raise FileNotFoundError(bundle / name)
    for path in (bundle, *bundle.rglob("*")):
        mask = 0o005 if path.is_dir() or path == bundle / "nginx" else 0o004
        if path.stat().st_mode & mask != mask:
            raise PermissionError(f"Container UID cannot access {path}")


def summary(directory):
    """Match the checked-out inventory to evidence from this workflow run."""
    model = model_identity()
    print(f"Gen-{model['generation']} · SHA-256 `{model['sha256']}`\n")
    missing = []
    print("| Profile | Attachment | Checks | Body | Agent outage | Recovery |")
    print("|---|---|---:|---|---|---|")
    for profile in PROFILES:
        path = directory / ("ingress-profile-" + profile) / "result.json"
        if not path.is_file():
            missing.append(profile)
            print(f"| {profile} | {protocol(profile)} | missing | — | — | — |")
            continue
        result = json.loads(path.read_text())
        if result["profile"] != profile or result["protocol"] != protocol(profile):
            raise ValueError(f"mismatched evidence for {profile}")
        if result.get("model") != model:
            raise ValueError(f"model mismatch for {profile}")
        if profile == "nginx-native":
            from upstream import I0
            if result.get("reference") != I0["attachment"]:
                raise ValueError("missing upstream comparison")
        observed = {(row["path"], row["status"]) for row in result["responses"]}
        required = {("/i0-deny", 403), ("/i0-after", 200), ("/i0-post", 200)}
        body = "headers only"
        if profile not in HEADERS_ONLY:
            required.update({("/i0-body", 403), ("/i0-body", 200)})
            body = "2 KiB"
        if profile in GATEWAYS or profile == "envoy-go":
            required.update({("/i0-boundary", 200), ("/i0-oversize", 413)})
            body = "2 KiB + 64 KiB limit"
        if profile in GATEWAYS:
            required.add(("/i0-resumed", 200))
            if result["outage"] != 503:
                raise ValueError(f"missing outage verdict for {profile}")
        if profile in NATIVE:
            if result.get("native_pause") != 403:
                raise ValueError(f"missing native fail-close verdict for {profile}")
            if result.get("native_resumed_hits") != 1:
                raise ValueError(f"missing native recovery evidence for {profile}")
        actions = {action for _, _, action in result["events"]}
        if actions != {"Prevent", "Detect"} or not required <= observed:
            raise ValueError(f"incomplete checks for {profile}")
        if result["origin"]["/i0-deny"] or result["origin"]["/i0-offline"]:
            raise ValueError(f"incomplete checks for {profile}")
        recovery = ("IPC + " if profile in NATIVE or profile in GATEWAYS else "") + result["recovery"]
        print(f"| {profile} | {protocol(profile)} | {len(result['responses'])} | {body} | "
              f"{result.get('native_pause') or result['outage'] or 'untested'} | {recovery} |")
    if missing:
        raise ValueError("missing profiles: " + ", ".join(missing))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-bundle", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()
    if args.summary:
        summary(args.summary)
    elif args.check_bundle:
        check_bundle(args.check_bundle)
    else:
        print(json.dumps(PROFILES))
