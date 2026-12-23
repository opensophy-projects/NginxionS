import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

import cluster
import gateway
import pods
import profiles
import smoke
import upstream


class ProfilesTest(unittest.TestCase):
    def test_gen3_card_matches_source_and_running_agent(self):
        model = profiles.model_identity()
        self.assertEqual(model["generation"], 3)
        execute = Mock(return_value=model["sha256"] + "  /etc/cp/conf/waap/waap.data")
        self.assertEqual(smoke.running_model(execute), model)
        execute.assert_called_once_with("sha256sum", "/etc/cp/conf/waap/waap.data")
        older = profiles.CARDS / "gen-2"
        execute.return_value = json.loads((older / "model-card.json").read_text())["sha256"]
        with self.assertRaisesRegex(AssertionError, "installed model"):
            smoke.running_model(execute)
        with self.assertRaisesRegex(ValueError, "differs from Gen-3"):
            profiles.model_identity(builtin=older / "waap.data")

    def test_unapproved_or_mislabelled_model_cannot_be_the_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "gen-3"
            directory.mkdir()
            (directory / "waap.data").symlink_to(profiles.BUILTIN)
            card = json.loads((profiles.CARDS / "gen-3/model-card.json").read_text())
            for key, value, reason in (("generation", 2, "generation"), ("gate", {"passed": False}, "training gate"),
                                       ("train_name", "other", "training name")):
                (directory / "model-card.json").write_text(json.dumps({**card, key: value}))
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, reason):
                    profiles.model_identity(cards=Path(tmp))

    def test_comparison_requires_same_nginx_and_distinct_modules(self):
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root) / "fork", Path(root) / "upstream"
            for bundle in (a, b):
                (bundle / "lib").mkdir(parents=True)
                (bundle / "nginx").write_bytes(b"nginx")
                (bundle / "lib/libngx_module.so").write_text(bundle.name)
            smoke.check_pair(a, b)
            with self.assertRaisesRegex(ValueError, "identical modules"):
                smoke.check_pair(a, a)
            (b / "nginx").write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "same NGINX"):
                smoke.check_pair(a, b)

    def test_reference_compares_observed_behavior(self):
        result = dict(profile="nginx-native", protocol="native", model=profiles.model_identity(),
                      responses=[{"status": 403}], events=[["/i0-deny", "edge.test", "Prevent"]],
                      origin={"/i0-deny": 0}, outage=None, recovery="proxy-restart")
        smoke.compare(result, dict(result, timestamp="different run"))
        for key in result:
            with self.subTest(key=key), self.assertRaisesRegex(AssertionError, key):
                smoke.compare(result, {**result, key: "changed"})

    def test_inventory(self):
        required = {"nginx", "nginx-native", "swag", "envoy", "envoy-go",
                    "kong", "kong-lua", "apisix", "nginx-musl", "swag-native", "ingress-nginx-native", "traefik-ingress", "kong-k8s", "apisix-k8s",
                    "traefik", "ingress-nginx", "istio", "envoy-gateway", "gateway-envoy", "gateway-kgateway",
                    "gateway-nginx", "gateway-cilium", "gateway-istio", "gateway-traefik", "gateway-kong"}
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

    ready = json.dumps({"items": [{"endpoints": [{"conditions": {"ready": True}, "addresses": ["192.0.2.1"]}]}]})

    def test_controllers(self):
        for name in profiles.KUBE:
            def responses(*args, **kwargs):
                return self.ready if "endpointslices" in args else "web"
            with self.subTest(name=name), patch.object(cluster, "kubectl", side_effect=responses) as cli, \
                    patch.object(cluster, "helm") as helm, patch.object(cluster.subprocess, "Popen"):
                cluster.install(name, {"edge": "192.0.2.1", "app": "192.0.2.2"})
                objects = [json.loads(c.kwargs["data"]) for c in cli.call_args_list if c.kwargs.get("data")]
                self.assertEqual(sum(r["kind"] == "EndpointSlice" for r in objects), 2)
                if name == "istio":
                    provider = helm.call_args_list[1].args[-1]["meshConfig"]["extensionProviders"][0]
                    self.assertFalse(provider["envoyExtAuthzHttp"]["failOpen"])
                    self.assertEqual(provider["envoyExtAuthzHttp"]["statusOnError"], "503")
                    self.assertEqual(objects[-1]["spec"]["action"], "CUSTOM")
                elif name == "envoy-gateway":
                    self.assertFalse(objects[-1]["spec"]["extAuth"]["failOpen"])
                else:
                    self.assertIn("auth-url", str(objects[-1]["metadata"]["annotations"]))

    def test_admission_retries_only_startup_errors(self):
        def error(msg):
            return cluster.subprocess.CalledProcessError(1, ["kubectl"], stderr=msg)
        webhook = 'failed calling webhook "validate.nginx.ingress.kubernetes.io"'
        with patch.object(cluster, "kubectl", side_effect=[self.ready, error(webhook + ": connection refused"),
                                                          error(webhook + ": no endpoints available"), "ok"]) as cli, \
                patch.object(cluster.time, "sleep"):
            pods.ingress("nginx")
            self.assertIn("kubernetes.io/service-name=ingress-nginx-controller-admission", cli.call_args_list[0].args)
            self.assertEqual(cli.call_count, 4)
        for msg in ("denied the request", "connection refused"):
            with patch.object(cluster, "kubectl", side_effect=[self.ready, error(msg)]):
                with self.assertRaises(cluster.subprocess.CalledProcessError):
                    pods.ingress("nginx")

    def test_gateway_backend(self):
        for profile, cls in profiles.GATEWAYS.items():
            with self.subTest(profile=profile):
                bundle = gateway.manifests(profile, "app", "edge", "agent", "policy", 8080, "web", "test")
                deployment, service, gw, route = bundle["items"]
                self.assertEqual(gw["spec"]["gatewayClassName"], cls)
                self.assertEqual(gw["spec"]["listeners"][0]["port"], 8000 if cls == "traefik" else 80)
                parent = gw["metadata"]["name"]
                self.assertEqual(route["spec"]["parentRefs"], [{"name": parent}])
                if profile == "gateway-kgateway":
                    self.assertNotEqual(parent, service["metadata"]["name"])
                    self.assertNotEqual(parent, deployment["metadata"]["name"])
                else:
                    self.assertEqual(parent, "web")
                self.assertEqual(route["spec"]["rules"], [{"backendRefs": [{"name": "web", "port": 9080}]}])
                self.assertEqual(service["spec"]["ports"], [{"name": "http", "port": 9080}])
                template = deployment["spec"]["template"]
                self.assertEqual(service["spec"]["selector"], template["metadata"]["labels"])
                spec = template["spec"]
                self.assertFalse(spec["automountServiceAccountToken"])
                edge, origin = spec["containers"]
                self.assertIn(pods.IPC, spec["initContainers"][0]["volumeMounts"])
                self.assertIn(pods.IPC, edge["volumeMounts"])
                self.assertNotIn("volumeMounts", origin)
                self.assertIn({"name": "EDGE_PROTOCOL", "value": profiles.protocol(profile)}, edge["env"])
                self.assertIn({"name": "EDGE_ORIGIN_PORT", "value": "8080"}, edge["env"])

    def test_gateway_status(self):
        conditions = [{"type": key, "status": "True", "observedGeneration": 1}
                      for key in ("Accepted", "ResolvedRefs")]
        route = {"metadata": {"generation": 1}, "status": {"parents": [
            {"controllerName": "controller", "parentRef": {"name": "web"}, "conditions": conditions}]}}
        self.assertTrue(gateway.accepted(route, "web", "controller"))
        self.assertFalse(gateway.accepted(route, "other", "controller"))
        self.assertFalse(gateway.accepted(route, "web", "other"))
        conditions[1]["observedGeneration"] = 0
        self.assertFalse(gateway.accepted(route, "web", "controller"))
        conditions.pop()
        self.assertFalse(gateway.accepted(route, "web", "controller"))

    def test_wait_for_ready_service_backend(self):
        empty = ['{"items":[]}', '{"items":[{"endpoints":null}]}', '{"items":[{"endpoints":[]}]}',
                 self.ready.replace("true", "false")]
        with patch.object(cluster, "kubectl", side_effect=[*empty, self.ready]) as cli, patch.object(cluster.time, "sleep"):
            cluster.wait_backend("default", "gateway")
            self.assertEqual(cli.call_count, len(empty) + 1)
            self.assertIn("kubernetes.io/service-name=gateway", cli.call_args.args)
            self.assertEqual(cli.call_args.args[-1], "json")

    def test_sidecar_is_local_and_shares_ipc(self):
        for name in profiles.PODS:
            files = pods.policy_files(name)
            with self.subTest(name=name):
                self.assertIn("NGINXIONS_FAIL_OPEN=false", files["nginxions-agent.env"])
                if name == "ingress-nginx-native":
                    controller = pods.controller_values()["controller"]
                    self.assertIn("load_module", controller["config"]["main-snippet"])
                    self.assertEqual(controller["config"]["http-snippet"], "cp-nano-nginx-attachment off;")
                    self.assertEqual(controller["config"]["location-snippet"], "cp-nano-nginx-attachment on;")
                    self.assertIn(pods.IPC, controller["extraVolumeMounts"])
                    containers = controller["extraInitContainers"]
                    self.assertIn({"name": "NGINXIONS_IPC_GID", "value": "82"}, containers[0]["env"])
                else:
                    spec = pods.gateway_pod(name)["spec"]
                    containers = spec["initContainers"] + spec["containers"]
                by_name = {c["name"]: c for c in containers}
                self.assertIn(pods.IPC, by_name["appsec"]["volumeMounts"])
                self.assertEqual(by_name["appsec"]["restartPolicy"], "Always")
                self.assertIn("registration", str(by_name["appsec"]["startupProbe"]))
                self.assertIn(pods.TOKEN, [m["mountPath"] for m in by_name["appsec"]["volumeMounts"]])
                if name in profiles.NATIVE:
                    self.assertNotIn("edge", by_name)
                    if name == "kong-k8s":
                        self.assertIn(pods.IPC, by_name["kong"]["volumeMounts"])
                else:
                    self.assertIn(pods.IPC, by_name["edge"]["volumeMounts"])
                    self.assertIn("127.0.0.1:9080/check", str(files))

    def test_controller_override_and_body_profiles(self):
        controller = pods.controller_values("registry.test/controller", "build-1", "registry.test/agent:build-1",
                                            "example-policy", "IfNotPresent")["controller"]
        self.assertEqual(controller["image"]["repository"], "registry.test/controller")
        self.assertEqual(controller["extraInitContainers"][0]["image"], "registry.test/agent:build-1")
        self.assertIn({"name": "policy", "configMap": {"name": "example-policy"}}, controller["extraVolumes"])
        self.assertTrue(profiles.HEADERS_ONLY.isdisjoint(profiles.PODS))
        self.assertTrue(profiles.HEADERS_ONLY.isdisjoint(profiles.MUSL))
        self.assertIn("forwardBody: true", pods.policy_files("traefik-ingress")["middleware.yml"])
        self.assertNotIn("routers:", pods.policy_files("traefik-ingress")["middleware.yml"])

    def test_warmup_needs_real_event(self):
        calls = []
        def check(fn, *_):
            calls.append(fn())
        with patch.object(smoke, "eventually", side_effect=check), patch.object(smoke.time, "sleep"), \
                patch.object(smoke, "request", side_effect=lambda path, *_: (403 if len(path) > 128 else 200, b"")):
            smoke.warmup(lambda: "")
        self.assertEqual(calls, [True, False, True])

    def test_native_interruption_requires_fail_close_and_recovery(self):
        agent = Mock(side_effect=["/proc/42/exe\n/proc/58/exe", "", ""])
        logs = Mock()
        send = Mock(side_effect=[(403, b""), (200, b'["GET","/i0-resumed",""]'), (403, b"")])
        with patch.object(smoke, "warmup") as warm:
            self.assertEqual(smoke.native_interruption(agent, send, logs), 403)
            warm.assert_called_once_with(logs, "resume", send)
        self.assertEqual(send.call_args_list, [call("/i0-offline"), call("/i0-resumed"), call("/i0-deny")])
        self.assertEqual(agent.call_args_list[-2:], [call("kill", "-STOP", "42", "58"),
                                                    call("kill", "-CONT", "42", "58")])
        for status in (200, 503):
            agent = Mock(side_effect=["/proc/42/exe", "", ""])
            with self.assertRaises(AssertionError):
                smoke.native_interruption(agent, Mock(return_value=(status, b"")), logs)
            self.assertEqual(agent.call_args, call("kill", "-CONT", "42"))

    def test_native_recovery_evidence_for_every_adapter(self):
        def probe(name, copies=1, reference=False):
            hits = []
            decisions = set()

            def send(path, host="edge.test", body=None):
                limited = path.startswith("/i0-limit-") or path == "/i0-body"
                if limited or path == "/i0-deny":
                    decisions.add((path, host, "Detect" if host == "watch.test" else "Prevent"))
                    if host == "edge.test":
                        return 403, b""
                if path == "/i0-oversize":
                    return 413, b""
                if path == "/i0-offline":
                    return 403, b""
                payload = json.dumps(["POST" if body else "GET", path, body or ""])
                hits.extend([payload] * (copies if path == "/i0-resumed" else 1))
                return 200, payload.encode()

            execute = Mock(side_effect=["/proc/42/exe", "", ""])
            with patch.object(smoke, "warmup"), patch.object(smoke, "events", return_value=decisions), \
                    patch.object(smoke, "running_model", return_value=model):
                return smoke.verify(name, Mock(), restart=Mock(), send=send, execute=execute,
                                    origin_logs=lambda: "\n".join(hits), reference=reference)

        model = profiles.model_identity()
        with tempfile.TemporaryDirectory() as root, patch("builtins.print"), \
                patch.object(profiles, "PROFILES", sorted(profiles.NATIVE)):
            directory = Path(root)
            for name in profiles.PROFILES:
                report = probe(name)
                if name == "nginx-native":
                    smoke.compare(probe(name, reference=True), report)
                    report["reference"] = upstream.I0["attachment"]
                result = directory / ("ingress-profile-" + name) / "result.json"
                result.parent.mkdir()
                result.write_text(json.dumps(report))
            profiles.summary(directory)
            for change in ({"native_pause": 200}, {"native_resumed_hits": 0}):
                result.write_text(json.dumps({**report, **change}))
                with self.assertRaisesRegex(ValueError, "missing native"):
                    profiles.summary(directory)
            for copies in (0, 2):
                with self.assertRaisesRegex(AssertionError, "origin request mismatch"):
                    probe("kong-k8s", copies)

    def test_native_envoy_holds_headers_until_body_verdict(self):
        config = (profiles.HERE / "envoy-native.yaml").read_text()
        buffer = config.index("- name: envoy.filters.http.buffer")
        self.assertLess(config.index("- name: envoy.filters.http.golang"), buffer)
        self.assertLess(buffer, config.index("- name: envoy.filters.http.router"))
        self.assertIn("max_request_bytes: 65536", config[buffer:])

    def test_handler_selection_rejects_invalid_processes_before_signalling(self):
        for path in ("", "invalid", "/proc/1/exe", "/proc/42/exe\n/proc/0/exe"):
            agent = Mock(return_value=path)
            with self.assertRaises(ValueError), pods.paused_handler(agent):
                self.fail("unexpected pause")
            agent.assert_called_once()

    def test_interruption_requires_new_edge_evidence_and_resumes_handler(self):
        failed = 'protocol=gateway request_id="" status=503'
        for status, after, accepted in [(503, failed, False), (502, failed + "\n" + failed, False),
                                        (503, failed + "\n" + failed, True)]:
            with self.subTest(status=status, after=after):
                agent = Mock(side_effect=["/proc/42/exe", "", ""])
                args = (agent, Mock(return_value=(status, b"")), Mock(side_effect=[failed, after]), Mock())
                if accepted:
                    self.assertEqual(gateway.check_interruption(*args), 503)
                else:
                    with self.assertRaises(AssertionError):
                        gateway.check_interruption(*args)
                self.assertEqual(agent.call_args_list[-2:], [call("kill", "-STOP", "42"), call("kill", "-CONT", "42")])
                args[-1].assert_called_once_with()
        agent = Mock(side_effect=["/proc/42/exe", "", ""])
        with self.assertRaises(OSError):
            gateway.check_interruption(agent, Mock(side_effect=OSError), Mock(return_value=""), Mock())
        self.assertEqual(agent.call_args, call("kill", "-CONT", "42"))

    def test_origin_matches_only_accepted_requests(self):
        rows = [{"path": "/i0-body", "status": 200}, {"path": "/i0-body", "status": 403},
                {"path": "/i0-oversize", "status": 413}]
        line = '["POST", "/i0-body", 2048]\n'
        counts = smoke.origin_counts(rows, line)
        self.assertEqual(counts, {"/i0-body": 1, "/i0-oversize": 0, "/i0-offline": 0})
        for log in ("", line * 2, line + '["GET", "/i0-offline", 0]', line + '["POST", "/i0-oversize", 65537]'):
            with self.subTest(log=log), self.assertRaises(AssertionError):
                smoke.origin_counts(rows, log)

    def test_coverage_needs_each_profile_and_its_own_result(self):
        with tempfile.TemporaryDirectory() as root, patch("builtins.print"), patch.object(profiles, "PROFILES", ["nginx"]):
            directory = Path(root)
            result = directory / "ingress-profile-nginx" / "result.json"
            result.parent.mkdir()
            with self.assertRaisesRegex(ValueError, "missing profiles"):
                profiles.summary(directory)
            report = {"profile": "nginx", "protocol": "forward", "model": profiles.model_identity(), "origin": {"/i0-deny": 0, "/i0-offline": 0},
                      "events": [["/i0-deny", "edge.test", "Prevent"], ["/i0-limit", "watch.test", "Detect"]],
                      "outage": 503, "recovery": "ipc", "responses": [
                          {"path": "/i0-deny", "status": 403}, {"path": "/i0-after", "status": 200},
                          {"path": "/i0-post", "status": 200}]}
            result.write_text(json.dumps(report))
            profiles.summary(directory)
            for change in ({"profile": "swag"}, {"responses": []}, {"events": []}, {"model": {}}):
                result.write_text(json.dumps({**report, **change}))
                with self.assertRaises(ValueError):
                    profiles.summary(directory)

    def test_runtime_libraries_are_isolated(self):
        self.assertNotIn("debian", profiles.library_path("envoy-go"))
        self.assertIn("/usr/local/kong/lib", profiles.library_path("kong-lua"))
        self.assertIn("/opt/appsec/debian", profiles.library_path("nginx-native"))

    def test_only_gateway_can_translate_an_observed_auth_failure_to_403(self):
        failed = ['protocol=envoy request_id="a" status=503']
        smoke.check_outage("envoy-gateway", 403, failed)
        smoke.check_outage("istio", 503, failed)
        for name, code, logs in [("istio", 403, failed), ("envoy-gateway", 403, []),
                                 ("envoy-gateway", 403, ["protocol=envoy status=403"]),
                                 ("envoy-gateway", 200, failed)]:
            with self.subTest(name=name, code=code, logs=logs), self.assertRaises(AssertionError):
                smoke.check_outage(name, code, logs)

    def test_fresh_agent_must_apply_profile(self):
        conf = {"is_fail_open_mode_enabled": 0, "fail_open_timeout": 500, "registration_thread_timeout_msec": 3000}
        with patch.object(smoke, "docker", return_value=json.dumps(conf)) as cli:
            smoke.check_agent_config()
            cli.return_value = json.dumps({**conf, "is_fail_open_mode_enabled": 1})
            with self.assertRaisesRegex(AssertionError, "is_fail_open_mode_enabled"):
                smoke.check_agent_config()

    def test_plugin_archive_must_be_readable_by_a_different_uid(self):
        with tempfile.TemporaryDirectory() as root:
            bundle = Path(root)
            for name in profiles.REQUIRED_PLUGINS:
                path = bundle / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
                path.chmod(0o755)
                for parent in path.parents:
                    if parent == bundle:
                        break
                    parent.chmod(0o755)
            with self.assertRaises(PermissionError):
                profiles.check_bundle(bundle)
            bundle.chmod(0o755)
            profiles.check_bundle(bundle)
            duplicate = bundle / "lib/libstdc++.so.6"
            duplicate.touch()
            with self.assertRaisesRegex(ValueError, "shadow"):
                profiles.check_bundle(bundle)
            duplicate.unlink()
            (bundle / "nginx").chmod(0o644)
            with self.assertRaises(PermissionError):
                profiles.check_bundle(bundle)

    def test_diff_includes_permissions_and_missing_files(self):
        self.assertEqual(upstream.delta({"a": "x", "b": "y"}, {"a": "z", "c": "q"}),
                         {"changed": ["a"], "missing": ["b"], "added": ["c"]})
