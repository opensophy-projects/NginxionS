"""Install one real controller on a disposable Kind cluster.

The agent and origin stay on the Kind docker network. EndpointSlices make
their addresses available to the controllers without host mounts in pods.
"""
import json
import subprocess
import time
import sys

from profiles import KUBE

CONTEXT = "kind-i0"
HEADERS = ["x-forwarded-for", "x-forwarded-proto", "content-type", "x-request-id", "user-agent",
           "cookie", "authorization"]


def kubectl(*args, data=None):
    result = subprocess.run(["kubectl", "--context", CONTEXT, *args], input=data, text=True, capture_output=True)
    if result.stderr:
        print(result.stderr, file=sys.stderr, end="")
    result.check_returncode()
    return result.stdout.strip()


def apply(api, kind, name, **options):
    obj = {"apiVersion": api, "kind": kind, "metadata": {"name": name, "namespace": "default"}}
    obj["metadata"].update(options.pop("meta", {}))
    admission = kind == "Ingress" and options["spec"].get("ingressClassName") == "nginx"
    if admission:
        wait_backend("ingress-nginx", "ingress-nginx-controller-admission")
    for attempt in range(30):
        try:
            return kubectl("apply", "-f", "-", data=json.dumps({**obj, **options}))
        except subprocess.CalledProcessError as error:
            msg = error.stderr or ""
            if (not admission or attempt == 29 or
                    'failed calling webhook "validate.nginx.ingress.kubernetes.io"' not in msg or
                    not any(e in msg for e in ("connection refused", "no endpoints available"))):
                raise
            time.sleep(2)


def service(name, ip, port):
    apply("v1", "Service", name, spec={"ports": [{"name": "http", "port": port, "protocol": "TCP"}]})
    apply("discovery.k8s.io/v1", "EndpointSlice", name,
          meta={"labels": {"kubernetes.io/service-name": name,
                           "endpointslice.kubernetes.io/managed-by": "i0.nginxions"}},
          addressType="IPv4", ports=[{"name": "http", "protocol": "TCP", "port": port}],
          endpoints=[{"addresses": [ip], "conditions": {"ready": True}}])


def helm(release, chart, version, ns, values):
    subprocess.run(["helm", "install", release, chart, "--kube-context", CONTEXT,
                    "--version", version, "--namespace", ns, "--create-namespace",
                    "--wait", "--timeout", "6m", "-f", "-"], input=json.dumps(values), text=True, check=True)


def ingress(version):
    url = f"https://raw.githubusercontent.com/kubernetes/ingress-nginx/controller-{version}/deploy/static/provider/cloud/deploy.yaml"
    kubectl("apply", "-f", url)
    kubectl("-n", "ingress-nginx", "patch", "service", "ingress-nginx-controller",
            "--type=merge", "-p", '{"spec":{"type":"ClusterIP","externalTrafficPolicy":null}}')
    kubectl("-n", "ingress-nginx", "rollout", "status", "deployment/ingress-nginx-controller", "--timeout=300s")
    apply("v1", "ConfigMap", "i0-headers", data={
        "X-Forwarded-Host": "$http_host", "X-Forwarded-Method": "$request_method",
        "X-Forwarded-Uri": "$request_uri", "X-Forwarded-Proto": "$scheme"})
    apply("networking.k8s.io/v1", "Ingress", "app", meta={"annotations": {
        "nginx.ingress.kubernetes.io/auth-url": "http://edge.default.svc.cluster.local:9080/check",
        "nginx.ingress.kubernetes.io/auth-proxy-set-headers": "default/i0-headers"}},
        spec={"ingressClassName": "nginx", "rules": [{"http": {"paths": [
            {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "app", "port": {"number": 8000}}}}
        ]}}]})
    return "ingress-nginx", "ingress-nginx-controller"


def istio(version):
    repo = f"istio-{version}/manifests/charts/"
    def chart(release, name, values):
        helm(release, repo + name, version, "istio-system", values)
    chart("istio-base", "base", {})
    provider = {"service": "edge.default.svc.cluster.local", "port": 9080, "timeout": "4s",
                "failOpen": False, "statusOnError": "503", "includeRequestHeadersInCheck": HEADERS,
                "includeRequestBodyInCheck": {"maxRequestBytes": 65536, "allowPartialMessage": False}}
    chart("istiod", "istio-control/istio-discovery", {"meshConfig": {"extensionProviders": [
        {"name": "appsec", "envoyExtAuthzHttp": provider}]}})
    chart("istio-ingress", "gateway", {"labels": {"istio": "ingress"}, "service": {"type": "ClusterIP"}})
    apply("networking.istio.io/v1", "Gateway", "web", spec={
        "selector": {"istio": "ingress"},
        "servers": [{"port": {"number": 80, "name": "http", "protocol": "HTTP"}, "hosts": ["*"]}]})
    apply("networking.istio.io/v1", "VirtualService", "app", spec={
        "gateways": ["web"], "hosts": ["*"], "http": [{"route": [
            {"destination": {"host": "app.default.svc.cluster.local", "port": {"number": 8000}}}]}]})
    apply("security.istio.io/v1", "AuthorizationPolicy", "appsec", meta={"namespace": "istio-system"},
          spec={"selector": {"matchLabels": {"istio": "ingress"}}, "action": "CUSTOM",
                "provider": {"name": "appsec"}, "rules": [{}]})
    return "istio-system", "istio-ingress"


def gateway(version):
    ns = "envoy-gateway-system"
    helm("eg", "oci://docker.io/envoyproxy/gateway-helm", version, ns, {})
    group = "gateway.networking.k8s.io"
    api = group + "/v1"
    kubectl("apply", "-f", "-", data=json.dumps({
        "apiVersion": api, "kind": "GatewayClass", "metadata": {"name": "eg"},
        "spec": {"controllerName": "gateway.envoyproxy.io/gatewayclass-controller"}}))
    apply(api, "Gateway", "web", spec={"gatewayClassName": "eg",
          "listeners": [{"name": "http", "protocol": "HTTP", "port": 80}]})
    apply(api, "HTTPRoute", "app", spec={"parentRefs": [{"name": "web"}],
          "rules": [{"backendRefs": [{"name": "app", "port": 8000}]}]})
    apply("gateway.envoyproxy.io/v1alpha1", "SecurityPolicy", "appsec", spec={
        "targetRefs": [{"group": group, "kind": "HTTPRoute", "name": "app"}],
        "extAuth": {"http": {"backendRefs": [{"name": "edge", "port": 9080}]},
                    "headersToExtAuth": HEADERS, "bodyToExtAuth": {"maxRequestBytes": 65536},
                    "timeout": "4s", "failOpen": False}})
    for _ in range(90):
        name = kubectl("-n", ns, "get", "svc", "-l", "gateway.envoyproxy.io/owning-gateway-name=web",
                       "-o", "jsonpath={.items[*].metadata.name}")
        if name:
            return ns, name
        time.sleep(2)
    raise TimeoutError("Envoy Gateway service")


def wait_backend(ns, svc):
    # A Service can exist before its first Pod is running. port-forward exits
    # immediately for a Pending pod even with --pod-running-timeout.
    for _ in range(90):
        data = json.loads(kubectl("-n", ns, "get", "endpointslices", "-l",
                                  "kubernetes.io/service-name=" + svc, "-o", "json"))
        if any(ep.get("conditions", {}).get("ready") is True and ep.get("addresses")
               for item in data["items"] for ep in item.get("endpoints") or []):
            return
        time.sleep(2)
    raise TimeoutError(f"No ready endpoints for {ns}/{svc}")


def install(name, ips):
    service("edge", ips["edge"], 9080)
    service("app", ips["app"], 8000)
    ns, svc = {"ingress-nginx": ingress, "istio": istio, "envoy-gateway": gateway}[name](KUBE[name])
    wait_backend(ns, svc)
    return subprocess.Popen(["kubectl", "--context", CONTEXT, "-n", ns, "port-forward",
                             "--address=127.0.0.1", "service/" + svc, "18080:80", "--pod-running-timeout=180s"])
