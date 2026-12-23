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

os.environ["APPSEC_PROXY"] = "http://proxy:8080"
container = webhook_server.get_sidecar_container()
assert container["args"] == ["--hybrid-mode", "--proxy", "http://proxy:8080"], container["args"]
os.environ.pop("APPSEC_PROXY")

review = {
    "apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
    "request": {"uid": "test-uid", "namespace": "default", "object": {
        "metadata": {"name": "app", "annotations": {}},
        "spec": {"containers": [{"name": "app", "image": "app:1", "env": []}],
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
print("webhook ok:", len(patch), "patches")
