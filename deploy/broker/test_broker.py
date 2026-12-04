import json
import unittest
from unittest.mock import Mock
from urllib.parse import urlencode

from broker import Denied, Limited, MANAGED, POLICY, PROJECT, SERVICE, dispatch, json_result


def container(ident, project, service):
    return {"Id": ident * 64, "State": "running", "Labels": {
        PROJECT: project, SERVICE: service, MANAGED: "true", "private-label": "private",
    }, "NetworkSettings": {"Networks": {project: {"IPAddress": "192.0.2.1"}}}}


class Isolation(unittest.TestCase):
    def setUp(self):
        self.rows = [container("a", "one", "openappsec"), container("b", "two", "openappsec"),
                     container("c", "one", "crowdsec"), container("d", "one", "control")]
        self.engine = Mock(side_effect=self.reply)
        self.throttle = Mock()

    def reply(self, method, path, *args):
        if path == "/containers/json?all=true":
            return json_result(self.rows)
        if path.endswith("/json"):
            return json_result({"Config": {"Env": ["secret"]}, "State": {"Health": {"Status": "healthy", "Log": ["private"]}}})
        return 200, None, b"ok"

    def run_request(self, method, path):
        return dispatch("one", method, path, self.engine, self.throttle)

    def test_inventory_and_inspect(self):
        _, _, data = self.run_request("GET", "/containers/json")
        self.assertNotIn(b'"two"', data)
        self.assertNotIn(b"private", data)
        _, _, data = self.run_request("GET", "/containers/" + "a"*64 + "/json")
        self.assertNotIn(b"secret", data)
        self.assertNotIn(b"private", data)
        self.assertEqual(json.loads(data)["State"]["Health"]["Status"], "healthy")
        _, _, data = self.run_request("GET", "/containers/" + "d"*12 + "/json")
        self.assertEqual(json.loads(data), {"Config": {"Labels": {PROJECT: "one"}}})

    def test_disallowed_operations(self):
        for method, ident, endpoint in [
            ("GET", "b", "logs?stdout=1&stderr=1&timestamps=1&tail=1"),
            ("POST", "b", "restart?t=10"), ("POST", "a", "kill?signal=SIGHUP"),
            ("POST", "c", "kill?signal=SIGTERM"), ("POST", "a", "exec"),
            ("GET", "a", "archive?path=/etc/passwd"), ("GET", "c", "archive?path=" + POLICY),
            ("GET", "a", "logs?stdout=1&stderr=1&timestamps=1&tail=all"),
        ]:
            with self.subTest(endpoint=endpoint), self.assertRaises(Denied):
                self.run_request(method, "/containers/" + ident*64 + "/" + endpoint)
        self.assertTrue(all(c.args == ("GET", "/containers/json?all=true") for c in self.engine.call_args_list))
        self.throttle.assert_not_called()

    def test_scoped_operations(self):
        for method, ident, action in [
            ("GET", "a", "logs?stdout=1&stderr=1&timestamps=1&tail=5000"),
            ("HEAD", "a", "archive?" + urlencode({"path": POLICY})),
            ("GET", "a", "archive?" + urlencode({"path": POLICY})),
            ("POST", "a", "restart?t=10"), ("POST", "c", "kill?signal=SIGHUP"),
        ]:
            path = "/containers/" + ident*64 + "/" + action
            self.assertEqual(self.run_request(method, path)[0], 200)
            self.assertEqual(self.engine.call_args.args[:2], (method, path))
        self.throttle.side_effect = Limited()
        with self.assertRaises(Limited):
            self.run_request("POST", "/containers/" + "c"*64 + "/restart?t=10")
        self.assertEqual(self.engine.call_args.args, ("GET", "/containers/json?all=true"))

    def test_external_discovery_only_sees_shared_network(self):
        self.rows[1]["NetworkSettings"]["Networks"]["one"] = {"IPAddress": "192.0.2.2"}
        _, _, data = self.run_request("GET", "/containers/json")
        external = next(r for r in json.loads(data) if r["Labels"] == {})
        self.assertEqual(list(external["NetworkSettings"]["Networks"]), ["one"])
        self.assertNotIn("Id", external)

    def test_cooldown_shared_between_requests(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from broker import reserve

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "limit"
            opener = open
            with patch("broker.open", side_effect=lambda _, *args, **kw: opener(path, *args, **kw)):
                with patch("broker.time.monotonic", side_effect=[100, 101, 111]):
                    reserve("one", "crowdsec")
                    with self.assertRaises(Limited):
                        reserve("one", "crowdsec")
                    reserve("one", "crowdsec")
