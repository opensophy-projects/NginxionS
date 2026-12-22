import json
import unittest
from unittest.mock import patch

import cluster
import profiles
import upstream


class ProfilesTest(unittest.TestCase):
    def test_inventory(self):
        required = {"nginx", "nginx-native", "nginx-proxy-manager", "npmplus", "swag", "envoy", "envoy-go",
                    "kong", "kong-lua", "apisix", "traefik", "ingress-nginx", "istio", "envoy-gateway"}
        self.assertEqual(set(profiles.PROFILES), required)
        for name, image in profiles.IMAGES.items():
            with self.subTest(name=name):
                self.assertRegex(image, r"@sha256:[0-9a-f]{64}$")
                args = profiles.proxy(name, "/plugins")
                self.assertIn(image, args)
                for arg in args:
                    if arg.startswith(str(profiles.HERE)):
                        self.assertTrue(profiles.Path(arg.split(":")[0]).is_file())
                self.assertEqual("--ipc" in args, name in profiles.NATIVE)
                self.assertEqual(profiles.protocol(name) == "native", name in profiles.NATIVE)

    def test_controllers(self):
        for name in profiles.KUBE:
            with self.subTest(name=name), patch.object(cluster, "kubectl", return_value="web") as cli, \
                    patch.object(cluster, "helm") as helm, patch.object(cluster.subprocess, "Popen"):
                cluster.install(name, {"edge": "192.0.2.1", "app": "192.0.2.2"})
                objects = [json.loads(c.kwargs["data"]) for c in cli.call_args_list if c.kwargs.get("data")]
                self.assertEqual(sum(r["kind"] == "EndpointSlice" for r in objects), 2)
                if name == "istio":
                    provider = helm.call_args_list[1].args[-1]["meshConfig"]["extensionProviders"][0]
                    self.assertFalse(provider["envoyExtAuthzHttp"]["failOpen"])
                    self.assertEqual(objects[-1]["spec"]["action"], "CUSTOM")
                elif name == "envoy-gateway":
                    self.assertFalse(objects[-1]["spec"]["extAuth"]["failOpen"])
                else:
                    self.assertIn("auth-url", str(objects[-1]["metadata"]["annotations"]))

    def test_diff_includes_permissions_and_missing_files(self):
        self.assertEqual(upstream.delta({"a": "x", "b": "y"}, {"a": "z", "c": "q"}),
                         {"changed": ["a"], "missing": ["b"], "added": ["c"]})
