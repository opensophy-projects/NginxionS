"""Pod-local open-appsec deployments for the disposable Kind compatibility cluster."""
import argparse
from contextlib import contextmanager
import json
import re
import subprocess

from cluster import CONTEXT, apply, kubectl, service, wait_backend
from profiles import APISIX, HERE, KONG, MUSL, TRAEFIK, library_path

NS = "ingress-nginx"
CTRL = "ingress-nginx-controller"
CONTROLLER = "registry.k8s.io/ingress-nginx/controller:v1.14.1@sha256:f95a79b85fb93ac3de752c71a5c27d5ceae10a18b61904dec224c1c6a4581e47"
IPC = {"name": "ipc", "mountPath": "/dev/shm"}
TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount"


# Only in disposable test containers. Match the executable rather than the
# truncated process name or a shell command that happens to contain it.
HANDLER = """
for exe in /proc/[0-9]*/exe; do
    case "$(readlink "$exe")" in
        */cp-nano-http-transaction-handler) echo "$exe" ;;
    esac
done
"""


@contextmanager
def paused_handler(execute):
    # Multiple workers can register separate transaction handlers.
    pids = []
    for path in execute("sh", "-ec", HANDLER).splitlines():
        match = re.fullmatch(r"/proc/([1-9][0-9]*)/exe", path)
        if not match or match[1] == "1":
            raise ValueError("unexpected handler pid")
        pids.append(match[1])
    if not pids:
        raise ValueError("no transaction handler")
    try:
        execute("kill", "-STOP", *pids)
        yield
    finally:
        execute("kill", "-CONT", *pids)


def environment(values):
    return [{"name": k, "value": v} for k, v in values.items()]


def volumes():
    return [{"name": "ipc", "emptyDir": {"medium": "Memory", "sizeLimit": "128Mi"}},
            {"name": "policy", "configMap": {"name": "i0-policy"}},
            {"name": "no-token", "emptyDir": {}}]


def mount(key, path):
    return {"name": "policy", "mountPath": path, "subPath": key, "readOnly": True}


def agent():
    # Keep the controller's service account out of the local-policy sidecar.
    return {"name": "appsec", "image": "i0-agent:local", "imagePullPolicy": "Never",
            # Start the agent first. Kong only tries to register during worker
            # initialization, before serving any requests.
            "restartPolicy": "Always",
            "startupProbe": {"exec": {"command": ["/bin/sh", "-ec",
                "test -S /dev/shm/check-point/cp-nano-attachment-registration"]},
                "periodSeconds": 2, "failureThreshold": 90},
            "command": ["/nginxions-entry.sh"], "args": ["--hybrid-mode"],
            "env": environment({"OPENAPPSEC_NANO_AGENT": "TRUE", "autoPolicyLoad": "true",
                                "NGINXIONS_LOCAL_SIDECAR": "true"}),
            "securityContext": {"runAsUser": 0, "runAsNonRoot": False, "allowPrivilegeEscalation": False},
            "volumeMounts": [IPC, {"name": "no-token", "mountPath": TOKEN, "readOnly": True},
                             mount("local_policy.yaml", "/ext/appsec/local_policy.yaml"),
                             mount("nginxions-agent.env", "/ext/appsec/nginxions-agent.env")]}


def controller_values(repository="i0-controller", tag="local", agent_image="i0-agent:local",
                      policy="i0-policy", pull="Never"):
    sidecar = agent()
    # The pinned ingress controller runs as 101:82. Keep the IPC sockets
    # at mode 0660 and share them only with its actual group.
    sidecar["env"].append({"name": "NGINXIONS_IPC_GID", "value": "82"})
    sidecar.update(image=agent_image, imagePullPolicy=pull)
    mounts = volumes()
    for volume in mounts:
        if volume["name"] == "policy":
            volume["configMap"]["name"] = policy
    return {"fullnameOverride": "ingress-nginx", "controller": {
        "image": {"repository": repository, "tag": tag, "digest": "", "pullPolicy": pull},
        "config": {"main-snippet": "load_module /opt/appsec/lib/libngx_module.so;",
                   # Leave the controller's Lua configuration listener alone.
                   # Only generated Ingress locations inspect application traffic.
                   "http-snippet": "cp-nano-nginx-attachment off;",
                   "location-snippet": "cp-nano-nginx-attachment on;", "worker-processes": "1"},
        "extraVolumes": mounts, "extraVolumeMounts": [IPC], "extraInitContainers": [sidecar],
        "service": {"type": "ClusterIP"}}}


def ingress(class_name):
    apply("networking.k8s.io/v1", "Ingress", "app", spec={
        "ingressClassName": class_name, "rules": [{"http": {"paths": [
            {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "app", "port": {"number": 8000}}}}
        ]}}]})


def proxy(name):
    if name == "kong-k8s":
        return {"name": "kong", "image": "i0-kong:local", "imagePullPolicy": "Never",
                "securityContext": {"runAsUser": 1000, "runAsGroup": 0, "allowPrivilegeEscalation": False},
                "volumeMounts": [IPC, mount("kong.yaml", "/tmp/i0.yaml")],
                "env": environment({"KONG_DATABASE": "off", "KONG_DECLARATIVE_CONFIG": "/tmp/i0.yaml",
                    "KONG_PROXY_LISTEN": "0.0.0.0:8080", "KONG_ADMIN_LISTEN": "off", "KONG_PREFIX": "/tmp/i0",
                    "KONG_NGINX_WORKER_PROCESSES": "1", "KONG_PLUGINS": "bundled,open-appsec-waf-kong-plugin",
                    "KONG_LUA_PACKAGE_PATH": "/opt/appsec/share/lua/5.1/?.lua;;",
                    "KONG_LUA_PACKAGE_CPATH": "/opt/appsec/lib/lua/5.1/?.so;/usr/local/kong/lib/?.so;;", "LD_LIBRARY_PATH": library_path(name)})}
    if name == "apisix-k8s":
        return {"name": "apisix", "image": APISIX, "env": environment({"APISIX_STAND_ALONE": "true"}),
                "volumeMounts": [mount("apisix-config.yaml", "/usr/local/apisix/conf/config.yaml"),
                                 mount("apisix.yaml", "/usr/local/apisix/conf/apisix.yaml")]}
    return {"name": "traefik", "image": TRAEFIK, "volumeMounts": [mount("middleware.yml", "/etc/i0.yml")],
            "args": ["--entrypoints.web.address=:8080", "--providers.file.filename=/etc/i0.yml",
                     "--providers.kubernetesingress=true", "--providers.kubernetesingress.namespaces=default",
                     "--entrypoints.web.http.middlewares=appsec@file", "--global.checknewversion=false"]}


def policy_files(name):
    data = {k: (HERE / k).read_text() for k in ("nginxions-agent.env", "local_policy.yaml")}
    if name == "kong-k8s":
        data["local_policy.yaml"] = data["local_policy.yaml"].replace('"watch.test"', '"watch.test:8080"')
        data["kong.yaml"] = (HERE / "kong.yaml").read_text()
    if name == "apisix-k8s":
        for key in ("apisix.yaml", "apisix-config.yaml"):
            data[key] = (HERE / key).read_text().replace("http://edge:", "http://127.0.0.1:")
        data["apisix.yaml"] = data["apisix.yaml"].replace("app:8000", "app.default.svc.cluster.local:8000")
    if name == "traefik-ingress":
        middleware = (HERE / "forward-auth.yml").read_text().split("  middlewares:\n", 1)[1]
        data["middleware.yml"] = "http:\n  middlewares:\n" + middleware.replace("http://edge:", "http://127.0.0.1:")
    return data


def traefik_access():
    # Namespaced access to the test backends. Only discovery of classes and
    # nodes needs cluster scope.
    group = "rbac.authorization.k8s.io"
    apply("v1", "ServiceAccount", "i0-traefik")
    for scope, resources in [
        ("Role", [("", ["services", "secrets", "endpoints"]), ("discovery.k8s.io", ["endpointslices"]),
                  ("networking.k8s.io", ["ingresses"])]),
        ("ClusterRole", [("networking.k8s.io", ["ingressclasses"]), ("", ["nodes"])])]:
        meta = {"name": "i0-traefik"}
        if scope == "Role":
            meta["namespace"] = "default"
        rules = [{"apiGroups": [api], "resources": names, "verbs": ["get", "list", "watch"]} for api, names in resources]
        for kind, body in [(scope, {"rules": rules}), (scope + "Binding", {
                "roleRef": {"apiGroup": group, "kind": scope, "name": meta["name"]},
                "subjects": [{"kind": "ServiceAccount", "name": meta["name"], "namespace": "default"}]})]:
            kubectl("apply", "-f", "-", data=json.dumps({"apiVersion": group + "/v1", "kind": kind, "metadata": meta, **body}))
    kubectl("apply", "-f", "-", data=json.dumps({"apiVersion": "networking.k8s.io/v1", "kind": "IngressClass",
        "metadata": {"name": "traefik"}, "spec": {"controller": "traefik.io/ingress-controller"}}))
    ingress("traefik")


def gateway_pod(name):
    containers = [proxy(name)]
    account = {}
    if name == "traefik-ingress":
        account["serviceAccountName"] = "i0-traefik"
    else:
        account["automountServiceAccountToken"] = False
    if name != "kong-k8s":
        containers.append({"name": "edge", "image": "i0-edge:local", "imagePullPolicy": "Never",
            "volumeMounts": [IPC, {"name": "no-token", "mountPath": TOKEN, "readOnly": True}],
            "env": environment({"EDGE_LISTEN": "127.0.0.1:9080", "EDGE_PROTOCOL": "forward"})})
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "i0-gateway", "namespace": "default"},
            "spec": {"volumes": volumes(), "initContainers": [agent()], "containers": containers, **account}}


def prepare(name, bundle):
    images = ["i0-agent:local"]
    if name == "ingress-nginx-native":
        root = bundle / "musl" / MUSL[name]
        dest, base, image = "/opt/appsec/lib/", CONTROLLER, "i0-controller:local"
    elif name == "kong-k8s":
        root = bundle
        dest, base, image = "/opt/appsec/", KONG, "i0-kong:local"
    else:
        images.append("i0-edge:local")
        root = None
    if root:
        subprocess.run(["docker", "build", "-t", image, "-f", "-", str(root)], check=True,
                       input=f"FROM {base}\nCOPY . {dest}\n", text=True)
        images.append(image)
    subprocess.run(["./kind", "load", "docker-image", "--name", "i0", *images], check=True)


def install(name, app_ip, bundle):
    prepare(name, bundle)
    service("app", app_ip, 8000)
    native = name == "ingress-nginx-native"
    ns = NS if native else "default"
    if native:
        kubectl("create", "namespace", ns)
    apply("v1", "ConfigMap", "i0-policy", meta={"namespace": ns}, data=policy_files(name))
    if native:
        subprocess.run(["helm", "install", "ingress-nginx", "./controller.tgz", "--kube-context", CONTEXT,
                        "-n", ns, "--wait", "--timeout", "6m", "-f", "-"], check=True,
                       input=json.dumps(controller_values()), text=True)
        ingress("nginx")
        wait_backend(ns, CTRL)
        target = "deployment/" + CTRL
        port = 80
    else:
        if name == "traefik-ingress":
            traefik_access()
        kubectl("apply", "-f", "-", data=json.dumps(gateway_pod(name)))
        target = "pod/i0-gateway"
        kubectl("wait", "--for=condition=Ready", target, "--timeout=240s")
        port = 8080
    return ns, target, port


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Render values for the Ingress NGINX 4.14.1 chart")
    parser.add_argument("--controller-repository", required=True, help="Controller with the matching module, without tag")
    parser.add_argument("--controller-tag", required=True)
    parser.add_argument("--agent-image", required=True)
    parser.add_argument("--policy-configmap", required=True)
    args = parser.parse_args()
    print(json.dumps(controller_values(args.controller_repository, args.controller_tag, args.agent_image,
                                       args.policy_configmap, "IfNotPresent"), indent=2))
