import unittest
from pathlib import Path
from unittest.mock import patch

import delivery


class DeliveryTest(unittest.TestCase):
    def test_cloud_markers_name_their_reason(self):
        for text, reason in [("url: https://my.openappsec.io", "SaaS"),
                             ("fog: https://inext-agents.cloud.ngen.checkpoint.com/", "Fog"),
                             ("- AGENT_TOKEN=${APPSEC_AGENT_TOKEN}", "token"),
                             ("  agentToken: x", "cloud options"),
                             ("args: [--fog, https://x]", "cloud arguments"),
                             ("  cloud: true", "log destination")]:
            with self.subTest(text=text):
                hits = [reason for pattern, reason in delivery.MARKERS if pattern.search(text)]
                self.assertTrue(any(reason.lower() in hit.lower() for hit in hits), hits)

    def test_compose_rejects_cloud_token_and_managed_profile(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docker-compose.yaml").write_text(
                "services:\n  appsec-agent:\n    environment:\n      - AGENT_TOKEN=${X}\n")
            (root / ".env").write_text("COMPOSE_PROFILES=standalone\n")
            with self.assertRaisesRegex(AssertionError, "cloud token"):
                delivery.check_compose(root)
            (root / "docker-compose.yaml").write_text(
                "services:\n  appsec-agent:\n    command: /cp-nano-agent --token x\n")
            with self.assertRaisesRegex(AssertionError, "cloud argument"):
                delivery.check_compose(root)
            (root / "docker-compose.yaml").write_text(
                "services:\n  appsec-agent:\n    command: /cp-nano-agent --hybrid-mode\n")
            (root / ".env").write_text("COMPOSE_PROFILES=\nAPPSEC_AUTO_POLICY_LOAD=false\n")
            with self.assertRaisesRegex(AssertionError, "standalone"):
                delivery.check_compose(root)
            (root / ".env").write_text("COMPOSE_PROFILES=standalone\nAPPSEC_AUTO_POLICY_LOAD=false\n")
            with self.assertRaisesRegex(AssertionError, "AUTO_POLICY_LOAD"):
                delivery.check_compose(root)

    def test_dockerfile_template_and_entrypoint(self):
        self.assertEqual(delivery.check_entrypoint(), "entry.sh")
        template = "\n".join(["FROM <DOCKER BASE IMAGE>", "USER <DOCKER USER>", "USER <DOCKER USER>"])
        self.assertIn("template", delivery.check_dockerfile(delivery.ATTACHMENT / "docker/Dockerfile"))
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "Dockerfile"
            file.write_text(template)
            self.assertTrue("template" in delivery.check_dockerfile(file))
            file.write_text("FROM alpine\nRUN echo --fog x\n")
            with self.assertRaisesRegex(AssertionError, "cloud arguments"):
                delivery.check_dockerfile(file)

    def test_chart_requires_local_agent_args_and_webhook(self):
        docs = [
            {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "svc"},
             "spec": {"ports": [{"name": "webhook", "port": 443, "targetPort": "webhook"}],
                      "selector": {"app": "controller"}}},
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "x-controller"},
             "spec": {"template": {"metadata": {"labels": {"app": "controller"}}, "spec": {"containers": [
                 {"name": "controller", "ports": [{"name": "webhook", "containerPort": 8443}]}]}}}},
            {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
             "metadata": {"name": "w"}, "webhooks": [{"name": "validate.nginx.ingress.kubernetes.io",
              "clientConfig": {"service": {"name": "svc"}}}], },
        ]
        with patch.object(delivery, "helm_docs", return_value=docs), patch.object(delivery, "run"):
            with self.assertRaisesRegex(AssertionError, "no CRD"):
                delivery.check_chart("helm", delivery.CHARTS_INGRESS)
