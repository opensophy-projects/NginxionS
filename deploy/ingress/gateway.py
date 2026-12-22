"""Portable Gateway API v1 backend and disposable Kind controller fixtures."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

import pods
from cluster import apply, helm, kubectl
from profiles import GATEWAYS, HERE, KUBE, ORIGIN

API = "gateway.networking.k8s.io/v1"


def manifests(profile, app, edge, agent, policy, port, name, namespace, gateway_class=None, test=False):
    if not 1 <= port <= 65535 or port == 9080:
        raise ValueError("invalid loopback application port")

    def resource(api, kind, spec, resource_name=name):
        return {"apiVersion": api, "kind": kind, "metadata": {"name": resource_name, "namespace": namespace}, "spec": spec}

    pull = "Never" if test else "IfNotPresent"
    sidecar = pods.agent()
    sidecar.update(image=agent, imagePullPolicy=pull)
    volumes = pods.volumes()
    for volume in volumes:
        if volume["name"] == "policy":
            volume["configMap"]["name"] = policy
    application = {"name": "origin", "image": app,
                   "env": pods.environment({"BIND": "127.0.0.1", "PORT": str(port)})}
    if test:
        application.update(command=["python", "/app.py"], volumeMounts=[pods.mount("app.py", "/app.py")])
    attachment = {"name": "edge", "image": edge, "imagePullPolicy": pull,
                  "volumeMounts": [pods.IPC], "env": pods.environment({
                      "EDGE_PROTOCOL": "gateway", "EDGE_LISTEN": ":9080", "EDGE_ORIGIN_PORT": str(port)}),
                  "readinessProbe": {"tcpSocket": {"port": 9080}}}
    labels = {"nginxions.io/protected-backend": name}
    deployment = resource("apps/v1", "Deployment", {
        "selector": {"matchLabels": labels}, "template": {"metadata": {"labels": labels},
        "spec": {"automountServiceAccountToken": False, "initContainers": [sidecar], "volumes": volumes,
                 "containers": [attachment, application]}}})
    service = resource("v1", "Service", {"selector": labels, "ports": [{"name": "http", "port": 9080}]})
    # kgateway creates its own Service and Deployment named after the Gateway.
    # Sharing that name with the backend merges the two Services during reconciliation.
    gateway_name = name + "-gw" if profile == "gateway-kgateway" else name
    if len(gateway_name) > 63:
        raise ValueError("gateway name exceeds 63 characters including controller suffix")
    gateway = resource(API, "Gateway", {"gatewayClassName": gateway_class or GATEWAYS[profile],
        "listeners": [{"name": "web", "protocol": "HTTP", "port": 8000 if profile == "gateway-traefik" else 80,
                       "allowedRoutes": {"namespaces": {"from": "Same"}}}]}, gateway_name)
    route = resource(API, "HTTPRoute", {"parentRefs": [{"name": gateway_name}],
        "rules": [{"backendRefs": [{"name": name, "port": 9080}]}]})
    return {"apiVersion": "v1", "kind": "List", "items": [deployment, service, gateway, route]}


def install_controller(profile):
    def install(chart, version, repo, values, ns):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["helm", "pull", chart, "--repo", repo, "--version", version,
                            "--destination", tmp], check=True)
            helm(chart, str(Path(tmp) / f"{chart}-{version}.tgz"), version, ns, values)

    if profile == "gateway-cilium":
        ip = subprocess.check_output(["docker", "inspect", "-f", "{{.NetworkSettings.Networks.kind.IPAddress}}",
                                      "i0-control-plane"], text=True).strip()
        install("cilium", "1.19.7", "https://helm.cilium.io", {
            "kubeProxyReplacement": True, "k8sServiceHost": ip, "k8sServicePort": 6443,
            "gatewayAPI": {"enabled": True, "gatewayClass": {"create": "true"}},
            "operator": {"replicas": 1}, "ipam": {"mode": "kubernetes"}}, "kube-system")
        kubectl("wait", "nodes", "--all", "--for=condition=Ready", "--timeout=180s")
        kubectl("apply", "-f", "-", data=json.dumps({"apiVersion": "cilium.io/v2",
            "kind": "CiliumLoadBalancerIPPool", "metadata": {"name": "test"},
            "spec": {"blocks": [{"cidr": "192.0.2.0/28"}]}}))
        return

    # Kind has no cloud load balancer. Assign status addresses only, no BGP/L2.
    install("metallb", "0.15.3", "https://metallb.github.io/metallb",
            {"speaker": {"enabled": False}}, "metallb-system")
    apply("metallb.io/v1beta1", "IPAddressPool", "test", meta={"namespace": "metallb-system"},
          spec={"addresses": ["192.0.2.10-192.0.2.29"]})
    if profile == "gateway-kgateway":
        for chart in ("kgateway-crds", "kgateway"):
            helm(chart, "oci://cr.kgateway.dev/kgateway-dev/charts/" + chart, "v2.2.0", "kgateway-system", {})
    elif profile == "gateway-nginx":
        helm("ngf", "oci://ghcr.io/nginx/charts/nginx-gateway-fabric", "2.3.0", "nginx-gateway", {})
    elif profile == "gateway-istio":
        version = KUBE["istio"]
        for release, chart in [("istio-base", "base"), ("istiod", "istio-control/istio-discovery")]:
            helm(release, f"istio-{version}/manifests/charts/{chart}", version, "istio-system", {})
    elif profile == "gateway-traefik":
        install("traefik", "39.0.8", "https://traefik.github.io/charts",
                {"providers": {"kubernetesGateway": {"enabled": True}}, "gateway": {"enabled": False},
                 "gatewayClass": {"name": "traefik"}}, "traefik")
    elif profile in ("gateway-envoy", "gateway-kong"):
        meta = {"name": GATEWAYS[profile]}
        if profile == "gateway-envoy":
            helm("eg", "oci://docker.io/envoyproxy/gateway-helm", KUBE["envoy-gateway"], "envoy-gateway-system", {})
            controller = "gateway.envoyproxy.io/gatewayclass-controller"
        else:
            install("kong", "2.52.0", "https://charts.konghq.com", {"ingressController": {"enabled": True}}, "kong")
            controller = "konghq.com/kic-gateway-controller"
            meta["annotations"] = {"konghq.com/gatewayclass-unmanaged": "true"}
        kubectl("apply", "-f", "-", data=json.dumps({"apiVersion": API, "kind": "GatewayClass",
                "metadata": meta, "spec": {"controllerName": controller}}))
    else:
        raise ValueError(profile)


def accepted(route, parent, controller):
    for ref in route.get("status", {}).get("parents", []):
        if ref["parentRef"]["name"] == parent and ref["controllerName"] == controller:
            ready = {c["type"] for c in ref["conditions"] if c["status"] == "True"
                     and c.get("observedGeneration") == route["metadata"]["generation"]}
            if {"Accepted", "ResolvedRefs"} <= ready:
                return True
    return False


CLIENT = """
import http.client, json, sys
ip, path, host, body = json.load(sys.stdin)
con = http.client.HTTPConnection(ip, 80, timeout=8)
try:
    con.request("GET" if body is None else "POST", path, body=body,
                headers={"Host": host, "Content-Type": "text/plain"})
    r = con.getresponse()
    print(json.dumps([r.status, r.read().decode(errors="replace")]))
except (OSError, http.client.HTTPException):
    print("null")
finally:
    con.close()
"""


def run(profile, logs, verify, eventually, check_agent_config):
    install_controller(profile)
    cls = "gatewayclass.gateway.networking.k8s.io/" + GATEWAYS[profile]
    eventually(lambda: kubectl("get", cls, "--ignore-not-found", "-o", "name"), 180)
    kubectl("wait", cls, "--for=condition=Accepted", "--timeout=180s")
    controller = kubectl("get", cls, "-o", "jsonpath={.spec.controllerName}")
    subprocess.run(["./kind", "load", "docker-image", "--name", "i0", "i0-agent:local", "i0-edge:local"], check=True)
    name = "i0-web"
    target = "deployment/" + name
    apply("v1", "ConfigMap", "i0-policy", data={**pods.policy_files(profile), "app.py": (HERE / "app.py").read_text()})
    apply("v1", "Pod", "i0-client", spec={"automountServiceAccountToken": False, "containers": [
        {"name": "client", "image": ORIGIN, "command": ["python", "-c", "import time; time.sleep(1800)"]}]})
    objects = manifests(profile, ORIGIN, "i0-edge:local", "i0-agent:local", "i0-policy", 8000, name, "default", test=True)
    gateway_name = next(o["metadata"]["name"] for o in objects["items"] if o["kind"] == "Gateway")
    kubectl("apply", "-f", "-", data=json.dumps(objects))
    kubectl("wait", "pod/i0-client", "--for=condition=Ready", "--timeout=180s")
    kubectl("wait", "gateway.gateway.networking.k8s.io/" + gateway_name, "--for=condition=Programmed", "--timeout=300s")
    eventually(lambda: accepted(json.loads(kubectl("get", "httproute", name, "-o", "json")), gateway_name, controller), 180)
    # A fresh, single-controller cluster must have exactly one public HTTP Service.
    services = json.loads(kubectl("get", "svc", "-A", "-o", "json"))["items"]
    backend = next(s["spec"] for s in services if s["metadata"]["namespace"] == "default"
                   and s["metadata"]["name"] == name)
    if backend["type"] != "ClusterIP" or [p["port"] for p in backend["ports"]] != [9080]:
        raise AssertionError(f"controller changed protected backend Service: {backend}")
    ip, = [s["spec"]["clusterIP"] for s in services if s["spec"]["type"] == "LoadBalancer"
           and any(p["port"] == 80 for p in s["spec"]["ports"])]

    def send(path, host="edge.test", body=None):
        result = json.loads(kubectl("exec", "-i", "i0-client", "--", "python", "-c", CLIENT,
                                    data=json.dumps([ip, path, host, body])))
        if result is None:
            raise OSError("gateway unavailable")
        return result[0], result[1].encode()

    def read(container="appsec"):
        return kubectl("logs", target, "-c", container, "--tail=-1")

    def ready():
        kubectl("rollout", "status", target, "--timeout=300s")
        eventually(lambda: "Web AppSec Policy Loaded Successfully" in read(), 180)
        check_agent_config(kubectl("exec", target, "-c", "appsec", "--", "cat", "/dev/shm/cp_nano_http_attachment_conf"))

    def save(phase):
        for container in ("appsec", "origin", "edge"):
            (logs / f"{phase}-{container}.log").write_text(read(container))

    def restart():
        save("before")
        kubectl("rollout", "restart", target)
        ready()

    ready()
    try:
        verify(profile, read, restart, send, lambda: (logs / "before-origin.log").read_text() + "\n" + read("origin"))
    finally:
        save("after")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=GATEWAYS)
    for flag in ("app", "edge", "agent", "policy"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--name", default="protected-web")
    parser.add_argument("--namespace", default="default")
    parser.add_argument("--gateway-class")
    print(json.dumps(manifests(**vars(parser.parse_args())), indent=2))
