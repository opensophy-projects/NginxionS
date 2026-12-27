"""Admission webhook of openappsec/attachment/docker/openappsec-waf-webhook, run inside its image:
docker run --rm -v deploy/ingress/webhook_check.py:/tmp/webhook_check.py:ro <image> python3 /tmp/webhook_check.py
(the image has flask, kubernetes and PyYAML). The hook must inject the local agent sidecar (--hybrid-mode, no token or
Fog) and keep the original object otherwise."""
import base64
import json
import os
import sys

os.environ.update({
    "PROXY_KIND": "kong", "AGENT_IMAGE": "ghcr.io/openappsec/agent", "AGENT_TAG": "test",
    "CONFIG_MAP_REF": "appsec-settings-configmap", "SECRET_REF": "appsec-settings-secret",
    "REGISTERED_SERVER": "Kong",
    # the cloud variables of upstream are ignored: the sidecar always runs in local mode
    "TOKEN": "cloud-token", "AGENT_TOKEN": "cloud-token", "CUSTOM_FOG_ENABLED": "true",
    "FOG_ADDRESS": "https://fog.example",
})

import kubernetes.config  # noqa: E402

# the module loads the in-cluster configuration at import time; there is no cluster in this test
kubernetes.config.load_incluster_config = lambda *args, **kwargs: None
sys.path.insert(0, "/app")

import webhook_server  # noqa: E402

container = webhook_server.get_sidecar_container()
assert container["args"] == ["--hybrid-mode"], container["args"]
names = {item["name"] for item in container["env"]}
assert not names & {"AGENT_TOKEN", "TOKEN", "CUSTOM_FOG_ENABLED", "FOG_ADDRESS"}, names
assert container["image"] == "ghcr.io/openappsec/agent:test", container["image"]
assert {"name": "open-appsec-shm", "mountPath": "/dev/shm"} in container["volumeMounts"], container["volumeMounts"]

os.environ["APPSEC_PROXY"] = "http://proxy:8080"
container = webhook_server.get_sidecar_container()
assert container["args"] == ["--hybrid-mode", "--proxy", "http://proxy:8080"], container["args"]
os.environ.pop("APPSEC_PROXY")

review = {
    "apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
    "request": {"uid": "test-uid", "namespace": "default", "object": {
        "metadata": {"name": "app"},
        "spec": {"containers": [{"name": "proxy", "image": "app:1", "env": []}],
                 "initContainers": [], "volumes": []}}},
}
client = webhook_server.app.test_client()
response = client.post("/mutate", json=review)
assert response.status_code == 200, response.status_code
data = response.get_json()
assert data["response"]["allowed"] is True, data
patch = json.loads(base64.b64decode(data["response"]["patch"]))
added = [item for item in patch if item.get("path") == "/spec/containers/-"]
assert len(added) == 1, patch
injected = added[0]["value"]
assert injected["name"] == "open-appsec-nano-agent"
assert injected["args"] == ["--hybrid-mode"], injected["args"]
assert all(item["name"] != "AGENT_TOKEN" for item in injected["env"]), injected["env"]
# no metadata.annotations in the Pod: the whole map is added, not a missing nested path
annotation_patch = next((item for item in patch if item.get("path") == "/metadata/annotations"), None)
assert annotation_patch is not None, patch
assert json.loads(annotation_patch["value"]["original-configuration"]) == review["request"]["object"]["spec"]
# Kong: the proxy and the sidecar share /dev/shm
proxy_mounts = [item for item in patch if item.get("path", "").startswith("/spec/containers/0/volumeMounts")]
assert any({"name": "open-appsec-shm", "mountPath": "/dev/shm"} in (
    item["value"] if isinstance(item["value"], list) else [item["value"]]
) for item in proxy_mounts), patch
volumes = [item["value"] for item in patch if item.get("path") == "/spec/volumes/-"]
assert {"name": "open-appsec-shm", "emptyDir": {"medium": "Memory"}} in volumes, volumes

# Istio 1.32+ keeps the Envoy version in ENVOY_VERSION.txt, not WORKSPACE
class FakeResponse:
    status_code = 200
    text = "1.40.3-dev\n"
original_get = webhook_server.requests.get
webhook_server.requests.get = lambda url, **kwargs: FakeResponse()
try:
    assert webhook_server.get_envoy_version_for_istio("1.32.0") == "1.40"
finally:
    webhook_server.requests.get = original_get

# #103: the CA patch of the webhook configuration is a plain dict and keeps every other webhook untouched.
import tempfile  # noqa: E402

import secretgen  # noqa: E402

os.environ["K8S_NAMESPACE"] = "default"
certs = tempfile.mkdtemp()
with open(os.path.join(certs, "ca.crt"), "wb") as cert_file:
    cert_file.write(b"test-ca")
secretgen.GENERATED_CERTS_FOLDER = certs + "/"
secretgen.keygen.generate_keys = lambda *args, **kwargs: None

class FakeMeta:
    name = "openappsec-waf.injector.cp"

class FakeFound:
    metadata = FakeMeta()
    webhooks = [
        {"name": "openappsec-waf.injector.cp", "clientConfig": {"caBundle": "old"}},
        {"name": "other.webhook", "clientConfig": {"caBundle": "keep"}},
    ]

class FakeList:
    items = [FakeFound()]

patched = {}
class FakeAdmissionApi:
    def list_mutating_webhook_configuration(self):
        return FakeList()
    def patch_mutating_webhook_configuration(self, name, body, pretty=None):
        patched["name"] = name
        patched["body"] = body
        return {"ok": True}

class FakeApiClient:
    def sanitize_for_serialization(self, obj):
        return obj

secretgen.client.AdmissionregistrationV1Api = lambda: FakeAdmissionApi()
secretgen.client.ApiClient = lambda: FakeApiClient()
secretgen.main()
assert patched["name"] == "openappsec-waf.injector.cp", patched
assert patched["body"]["webhooks"][0]["clientConfig"]["caBundle"] == base64.b64encode(b"test-ca").decode()
assert patched["body"]["webhooks"][1]["clientConfig"]["caBundle"] == "keep"
print("webhook ok:", len(patch), "patches; CA patch ok")
