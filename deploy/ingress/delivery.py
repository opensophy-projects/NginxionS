"""Checks of the original delivery files of open-appsec kept in the fork: the Helm charts, their CRDs and admission
webhooks, the Docker Compose examples, the Dockerfiles and the entrypoint. No cloud of open-appsec is allowed."""
import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OPENAPPSEC = ROOT / "openappsec"
AGENT = OPENAPPSEC / "agent"
ATTACHMENT = OPENAPPSEC / "attachment"
CHARTS = AGENT / "build_system/charts"
CHARTS_INGRESS = "open-appsec-k8s-nginx-ingress"
CHARTS_KONG = "open-appsec-kong"
COMPOSE_DIRS = sorted(
    {path.parent for path in (AGENT / "deployment").rglob("docker-compose.yaml")}
    | {path.parent for path in (AGENT / "build_system/apisix").rglob("docker-compose.yaml")}
)
DOCKERFILES = sorted(
    [AGENT / "build_system/docker/Dockerfile", ATTACHMENT / "docker/Dockerfile"]
    + [path for path in (ATTACHMENT / "docker").rglob("Dockerfile") if path != ATTACHMENT / "docker/Dockerfile"]
)
SHELL_SCRIPTS = [
    AGENT / "build_system/docker/entry.sh",
    ATTACHMENT / "docker/openappsec-waf-webhook/run.sh",
    ATTACHMENT / "docker/openappsec-envoy-attachments/prepare_attachment.sh",
]
OPENAPPSEC_CRDS = {
    "customresponses.openappsec.io", "exceptions.openappsec.io", "logtriggers.openappsec.io",
    "policies.openappsec.io", "practices.openappsec.io", "sourcesidentifiers.openappsec.io",
    "trustedsources.openappsec.io",
}
# Only the delivery files: the agent code itself refuses --token and --fog in entry.sh with a message.
MARKER_ROOTS = [
    AGENT / "deployment", AGENT / "build_system/charts", AGENT / "build_system/apisix",
    AGENT / "examples", ATTACHMENT / "docker",
]
MARKERS = [
    (re.compile(r"my\.openappsec\.io"), "address of the open-appsec SaaS"),
    (re.compile(r"inext-agents[\w.-]*\.cloud\.ngen\.checkpoint\.com"), "Fog of the vendor of the agent"),
    (re.compile(r"APPSEC_AGENT_TOKEN|AGENT_TOKEN"), "token of the cloud management"),
    (re.compile(r"\bagentToken\b|\bcustomFog\b|\bfogAddress\b"), "cloud options of the charts"),
    (re.compile(r"--fog\b|--token\b"), "cloud arguments of the agent"),
    (re.compile(r"^\s*cloud:\s*true\s*$"), "log destination of the cloud"),
]
SKIP_DIRS = {".git", "__snapshots__", "charts", "changelog", "ci", "example-values"}
TEXT_SUFFIXES = {".yaml", ".yml", ".env", ".sh", ".py", ".json", ".txt", ".conf", ".cfg"}


def run(cmd, cwd=None):
    result = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd))}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def load_yaml(text):
    import yaml
    return [doc for doc in yaml.safe_load_all(text) if doc]


def helm_docs(helm, chart, release="test", extra=()):
    values = ["--set", "appsec.persistence.learning.storageClass.name=standard"]
    if chart == CHARTS_KONG:
        values += ["--set", "appsec.userEmail=test@example.com"]
    out = run([str(helm), "template", release, str(CHARTS / chart), "--namespace", "default", "--include-crds",
               *values, *extra])
    return load_yaml(out)


def check_chart(helm, chart):
    helm = Path(helm)
    run([str(helm), "lint", str(CHARTS / chart)])
    docs = helm_docs(helm, chart)
    crds = {doc["metadata"]["name"]: doc for doc in docs if doc.get("kind") == "CustomResourceDefinition"}
    missing = OPENAPPSEC_CRDS - set(crds)
    if missing:
        raise AssertionError(f"{chart}: no CRD {sorted(missing)}")
    for name in OPENAPPSEC_CRDS:
        crd = crds[name]["spec"]
        if crd.get("group") != "openappsec.io" or crd["names"]["kind"] not in (
                "CustomResponse", "Exception", "LogTrigger", "Policy", "Practice", "SourcesIdentifier", "TrustedSource"):
            raise AssertionError(f"{chart}: unexpected CRD {name}")
        versions = {version["name"]: version for version in crd["versions"]}
        if "v1beta1" not in versions or not versions["v1beta1"].get("schema", {}).get("openAPIV3Schema"):
            raise AssertionError(f"{chart}: CRD {name} has no v1beta1 schema")
    # the local policy objects of the chart: cloud logging is off
    policy_kinds = {doc["kind"] for doc in docs if doc.get("apiVersion") == "openappsec.io/v1beta1"}
    if policy_kinds != {"Practice", "LogTrigger", "CustomResponse"}:
        raise AssertionError(f"{chart}: policy objects {sorted(policy_kinds)}")
    trigger = next(doc for doc in docs if doc.get("kind") == "LogTrigger")
    if trigger["spec"]["log-destination"].get("cloud") is not False:
        raise AssertionError(f"{chart}: LogTrigger sends logs to the cloud")
    # the agent sidecar: local mode only, no token or Fog
    agents = [c for doc in docs if doc.get("kind") in ("Deployment", "DaemonSet", "StatefulSet")
              for c in doc["spec"]["template"]["spec"]["containers"]
              if c.get("name") == "open-appsec" or "/cp-nano-agent" in (c.get("command") or [""])[0]]
    if not agents:
        raise AssertionError(f"{chart}: no agent container")
    for agent in agents:
        if agent.get("args") != ["--hybrid-mode"]:
            raise AssertionError(f"{chart}: agent args {agent.get('args')}")
        env = {item["name"] for item in agent.get("env", [])}
        if env & {"AGENT_TOKEN", "TOKEN", "FOG_ADDRESS", "CUSTOM_FOG_ENABLED"}:
            raise AssertionError(f"{chart}: cloud environment {sorted(env)}")
    # admission webhook of the ingress controller: its Service, port and matching pod
    webhooks = [doc for doc in docs if doc.get("kind") == "ValidatingWebhookConfiguration"]
    if len(webhooks) != 1:
        raise AssertionError(f"{chart}: webhook configurations {len(webhooks)}")
    services = {doc["metadata"]["name"]: doc for doc in docs if doc.get("kind") == "Service"}
    workloads = [doc for doc in docs if doc.get("kind") in ("Deployment", "DaemonSet", "StatefulSet")
                 and "template" in doc.get("spec", {})]
    webhook = webhooks[0]["webhooks"][0]
    name = webhook["name"]
    service = webhook["clientConfig"]["service"]
    if service["name"] not in services:
        raise AssertionError(f"{chart}: webhook service {service['name']} is not rendered")
    svc = services[service["name"]]
    port = next((p for p in svc["spec"]["ports"] if p.get("port") == 443 and p.get("targetPort") == "webhook"), None)
    if not port:
        raise AssertionError(f"{chart}: webhook service port {svc['spec']['ports']}")
    selector = svc["spec"]["selector"]
    matching = [doc for doc in workloads if all(doc["spec"]["template"]["metadata"].get("labels", {}).get(k) == v
                                                for k, v in selector.items())]
    if not matching:
        raise AssertionError(f"{chart}: no pod for webhook service {service['name']}")
    containers = matching[0]["spec"]["template"]["spec"]["containers"]
    if not any(any(p.get("name") == "webhook" for p in c.get("ports", [])) for c in containers):
        raise AssertionError(f"{chart}: webhook container port is not exposed")
    if chart == CHARTS_INGRESS:
        if name != "validate.nginx.ingress.kubernetes.io":
            raise AssertionError(f"{chart}: webhook {name}")
        if not any(doc.get("kind") == "Job" and doc["metadata"]["name"].endswith("-admission-create") for doc in docs):
            raise AssertionError(f"{chart}: no certificate job of the admission webhook")
    else:
        if name != "validations.kong.konghq.com":
            raise AssertionError(f"{chart}: webhook {name}")
        if not webhook["clientConfig"].get("caBundle"):
            raise AssertionError(f"{chart}: Kong validation webhook has no caBundle")
        if not any(doc.get("kind") == "Secret" and "validation-webhook-keypair" in doc["metadata"]["name"]
                   for doc in docs):
            raise AssertionError(f"{chart}: no keypair secret of the Kong validation webhook")
    # values: standalone, no cloud keys
    values = load_yaml((CHARTS / chart / "values.yaml").read_text())[0]
    appsec = values["appsec"]
    if appsec.get("mode") != "standalone":
        raise AssertionError(f"{chart}: appsec.mode {appsec.get('mode')}")
    if {"agentToken", "customFog"} & set(appsec):
        raise AssertionError(f"{chart}: cloud values {sorted({'agentToken', 'customFog'} & set(appsec))}")
    return {"chart": chart, "resources": len(docs), "crds": len(crds), "webhook": name}


def check_compose(directory, docker=False):
    env_file = directory / ".env"
    if docker and shutil.which("docker"):
        args = ["docker", "compose", "-f", str(directory / "docker-compose.yaml"), "config", "--format", "json"]
        if env_file.is_file():
            args = ["docker", "compose", "--env-file", str(env_file), "-f",
                    str(directory / "docker-compose.yaml"), "config", "--format", "json"]
        else:
            # the root deployment/swag has no .env: its services are all in the default profile
            args = ["docker", "compose", "-f", str(directory / "docker-compose.yaml"), "config", "--format", "json"]
        import json
        config = json.loads(run(args, cwd=directory))
        services = config["services"]
        for name, service in services.items():
            env = service.get("environment") or {}
            if {"AGENT_TOKEN", "APPSEC_AGENT_TOKEN"} & set(env):
                raise AssertionError(f"{directory}: cloud token in {name}")
            command = service.get("command") or []
            if any(arg in ("--fog", "--token") for arg in command):
                raise AssertionError(f"{directory}: cloud argument in {name}: {command}")
    else:
        compose = load_yaml((directory / "docker-compose.yaml").read_text())[0]
        for name, service in compose.get("services", {}).items():
            environment = service.get("environment", [])
            if isinstance(environment, dict):
                environment = [f"{k}={v}" for k, v in environment.items()]
            if any(re.match(r"(AGENT_TOKEN|APPSEC_AGENT_TOKEN)=", item) for item in environment):
                raise AssertionError(f"{directory}: cloud token in {name}")
            command = service.get("command") or ""
            if isinstance(command, str) and re.search(r"--(fog|token)\b", command):
                raise AssertionError(f"{directory}: cloud argument in {name}")
    text = env_file.read_text() if env_file.is_file() else ""
    if re.search(r"^\s*APPSEC_AGENT_TOKEN\s*=", text, re.M):
        raise AssertionError(f"{directory}: APPSEC_AGENT_TOKEN in .env")
    if re.search(r"^\s*COMPOSE_PROFILES\s*=\s*$", text, re.M) or not re.search(
            r"^\s*COMPOSE_PROFILES\s*=.*\bstandalone\b", text, re.M):
        # swag and the root deployment/nginx have no .env of their own: the agent runs standalone without it
        if env_file.is_file():
            raise AssertionError(f"{directory}: COMPOSE_PROFILES is not standalone")
    if re.search(r"^\s*APPSEC_AUTO_POLICY_LOAD\s*=\s*false", text, re.M):
        raise AssertionError(f"{directory}: APPSEC_AUTO_POLICY_LOAD=false")
    return directory.relative_to(ROOT).as_posix()


def check_markers():
    found = []
    for root in MARKER_ROOTS:
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix not in TEXT_SUFFIXES or set(path.parts) & SKIP_DIRS:
                continue
            for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                for pattern, reason in MARKERS:
                    if pattern.search(line):
                        found.append(f"{path.relative_to(ROOT)}:{number}: {reason}: {line.strip()[:120]}")
    if found:
        raise AssertionError("cloud markers in the delivery files:\n" + "\n".join(found))
    return len(MARKER_ROOTS)


def check_entrypoint():
    entry = AGENT / "build_system/docker/entry.sh"
    run(["bash", "-n", str(entry)])
    text = entry.read_text()
    for required in ("--hybrid_mode", "--proxy", "--token", "--fog", "AGENT_TOKEN"):
        if required not in text:
            raise AssertionError(f"entry.sh does not handle {required}")
    if re.search(r"^\s*(export\s+)?AGENT_TOKEN=", text, re.M):
        raise AssertionError("entry.sh exports AGENT_TOKEN")
    return "entry.sh"


def display(path):
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def check_dockerfile(path, docker=False):
    text = path.read_text()
    if "<DOCKER BASE IMAGE>" in text or "<DOCKER USER>" in text:
        # a template filled by nginx_version_configuration.sh --docker; only the placeholders are checked
        if text.count("<DOCKER BASE IMAGE>") != 1 or text.count("<DOCKER USER>") < 1:
            raise AssertionError(f"{path}: template placeholders")
        return f"{display(path)} (template)"
    if "FROM " not in text:
        raise AssertionError(f"{path}: no FROM")
    for pattern, reason in MARKERS:
        if pattern.search(text):
            raise AssertionError(f"{path}: {reason}")
    if docker and shutil.which("docker"):
        run(["docker", "buildx", "build", "--check", "-f", str(path), str(path.parent)])
    return display(path)


def check_shell(shellcheck):
    shellcheck = Path(shellcheck)
    for script in SHELL_SCRIPTS:
        run([str(shellcheck), "-S", "warning", str(script)])
    return len(SHELL_SCRIPTS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helm", default=shutil.which("helm"), help="helm binary (v3.16.4 in CI)")
    parser.add_argument("--shellcheck", default=shutil.which("shellcheck"), help="shellcheck binary")
    parser.add_argument("--docker", action="store_true", help="also run docker compose config and buildx --check")
    args = parser.parse_args()
    failures = []

    def step(name, fn):
        try:
            print(name, fn())
        except Exception as error:  # noqa: BLE001 - every step reports its reason
            failures.append(name)
            print(f"{name} FAIL: {error}", file=sys.stderr)

    if args.helm:
        for chart in (CHARTS_INGRESS, CHARTS_KONG):
            step(f"chart {chart}", lambda chart=chart: check_chart(args.helm, chart))
    else:
        failures.append("helm")
        print("helm: not found (pass --helm)", file=sys.stderr)

    def compose():
        if args.docker and not shutil.which("docker"):
            raise RuntimeError("docker is required with --docker")
        return [check_compose(directory, args.docker) for directory in COMPOSE_DIRS]

    step("compose", compose)
    step("cloud markers", check_markers)
    step("entrypoint", check_entrypoint)
    step("dockerfiles", lambda: [check_dockerfile(path, args.docker) for path in DOCKERFILES])
    if args.shellcheck:
        step("shellcheck", lambda: check_shell(args.shellcheck))
    else:
        print("shellcheck: not found (skipped)")

    if failures:
        print("FAIL: " + ", ".join(failures))
        sys.exit(1)
    print("delivery ok")


if __name__ == "__main__":
    main()
