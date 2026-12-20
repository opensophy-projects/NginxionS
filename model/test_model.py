"""Tests of the model tooling: python3 -m unittest discover -s model (numpy and scipy for the training tests)."""

import contextlib
import io
import json
import math
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import datasets  # noqa: E402
import waapmodel  # noqa: E402
from waapmodel import Model  # noqa: E402

try:
    import numpy  # noqa: F401
    import scipy  # noqa: F401

    HAVE_SCIPY = True
except ImportError:
    HAVE_SCIPY = False


def kd(type_, coef=None, score=1.0, **extra):
    value = {"false_positives": 0, "true_positives": 1, "score": score, "type": type_, **extra}
    if coef is not None:
        value["coef"] = coef
        value["new_score"] = 10 / (1 + math.exp(-coef))
    return value


class WaapModelTest(unittest.TestCase):
    def test_score_is_the_agents_logistic_regression(self):
        m = Model({"<script": kd(1, 2.0), "<script alert": kd(2, 1.0), "a b": kd(3, 5.0)},
                  {"false_positives": 0, "true_positives": 0, "intercept": -3.0, "log_nnz_coef": 0.5})
        self.assertTrue(m.linear)
        # known keyword, unknown keyword (0.3), known pair, special pair (always 0.8), unknown pair (0.8)
        z = -3.0 + 0.5 * math.log(5 + 1) + 2.0 + 0.3 + 1.0 + 0.8 + 0.8
        self.assertAlmostEqual(m.score(["<script", "new"], ["<script alert", "a b", "x y"]),
                               10 / (1 + math.exp(-z)))

    def test_pair_with_zero_score_and_coef_is_unknown(self):
        m = Model({"p q": {"type": 2, "score": 0, "coef": 0, "new_score": 0}}, {"intercept": 0, "log_nnz_coef": 0})
        self.assertEqual(m.coef("p q", True), waapmodel.DEFAULT_COMBI_COEF)
        # as a keyword the stored coefficient counts, even 0
        self.assertEqual(m.coef("p q", False), 0)

    def test_a_feature_the_agent_adds_is_neutral_for_a_model_that_does_not_know_it(self):
        """the model of the image was trained before the numerical features and the behavior indicators: the agent
        must not give them the default coefficient of an unknown word (ModelFeatures.h)"""
        m = Model({}, {"intercept": 0, "log_nnz_coef": 0})
        for name in ("len_16_", "words_8_", "specials_50_", "entropy_12_", "run_32_", "digits_30_",
                     "bhw_paths_60_", "bhw_notfound_10_", "bhw_nostatic"):
            self.assertEqual(m.coef(name, False), 0.0, name)
        # a word of the signatures keeps the default coefficient of the agent
        self.assertEqual(m.coef("jndi:", False), waapmodel.DEFAULT_KEYWORD_COEF)
        # a feature the model knows weighs what the model learned
        known = Model({"len_16_": kd(1, -0.7)}, {"intercept": 0, "log_nnz_coef": 0})
        self.assertAlmostEqual(known.coef("len_16_", False), -0.7)
        self.assertTrue(waapmodel.is_added_by_agent("bhw_nostatic"))
        self.assertTrue(waapmodel.is_added_by_agent("code_call"))
        # the agent weighs a call of a function itself (WaapScores.cc, ModelFeatures.cc)
        self.assertEqual(waapmodel.agent_weight("code_call"), 16.0)
        self.assertEqual(Model({"code_call": kd(1, 0.14)}, {}).coef("code_call", False), 16.0)
        for feature in waapmodel.PATTERN_FEATURES:
            self.assertTrue(waapmodel.is_added_by_agent(feature))
            self.assertEqual(waapmodel.agent_weight(feature), 16.0)
            self.assertEqual(Model({feature: kd(1, 0.14)}, {}).coef(feature, False), 16.0)
        self.assertFalse(waapmodel.is_added_by_agent("probing"))
        # the bucket is a number and the name ends with the separator
        self.assertFalse(waapmodel.is_added_by_agent("len_"))
        self.assertFalse(waapmodel.is_added_by_agent("len_16"))
        self.assertFalse(waapmodel.is_added_by_agent("lengthy_16_"))

    def test_a_value_with_a_call_of_a_function_is_code(self):
        """the value holds a call of a function ("alert.call(null,1)"): it is code, not a word of a dictionary
        (WaapScanner.cc). The agent adds the feature of it, and the model weighs it"""
        self.assertTrue(waapmodel.holds_call_of_function([".call", "call(", "null"]))
        self.assertTrue(waapmodel.holds_call_of_function(["apply(", "null", "null,"]))
        self.assertTrue(waapmodel.holds_call_of_function([".call"]))
        self.assertTrue(waapmodel.holds_call_of_function(["call("]))
        # the noise of a payload is not a call
        self.assertFalse(waapmodel.holds_call_of_function(["[4(", "/z(", "(("]))
        # a word of a dictionary is not a call
        self.assertFalse(waapmodel.holds_call_of_function(["or", "select", "union"]))
        self.assertFalse(waapmodel.holds_call_of_function([]))

    def test_round_trip_and_bytes(self):
        utf8 = "й".encode().decode("latin-1")  # how the dump writes the bytes of "й"
        broken = "\xd0"  # a lone byte: not UTF-8, JSON cannot carry it
        m = Model({"<script": kd(1, 1.5, special_links=["alert("]), utf8: kd(1, 0.7), broken: kd(1, 9.0)},
                  {"false_positives": 1, "true_positives": 2, "intercept": -1.0, "log_nnz_coef": 0.1})
        scores = m.to_scores()
        self.assertEqual(scores["version"], 1)
        self.assertEqual([p["key"] for p in scores["scorePools"]], ["base_scores", "headers_scores"])
        keys = [item["key"] for item in scores["scorePools"][0]["value"]["keyword_data"]]
        self.assertIn("й", keys)
        self.assertNotIn(broken, keys)
        back = Model.from_scores(json.loads(json.dumps(scores)))
        self.assertEqual(back.entries[utf8]["coef"], 0.7)
        self.assertEqual(back.entries["<script"]["special_links"], ["alert("])
        self.assertTrue(back.linear)

    def test_stock_format_version_0(self):
        m = Model.from_scores({"keyword_data": [{"key": "\u0000", "value": kd(1)}],
                               "keyword_stats": {"false_positives": 1, "true_positives": 2}})
        self.assertFalse(m.linear)
        self.assertIn("\x00", m.entries)

    def test_read_dump_skips_cut_lines(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "1.jsonl"
            p.write_text('{"sample":"s1","keywords":["a"],"combinations":[],"score":1}\n{"sample":"s1","keyw', "utf-8")
            self.assertEqual(len(waapmodel.read_dump([p])["s1"]), 1)


class DatasetsTest(unittest.TestCase):
    def test_site_groups(self):
        self.assertEqual(datasets.site_of("Legitimate/browsing_2024_amazon_hl.json"), "amazon")
        self.assertEqual(datasets.site_of("browsing_2024_amazon.json"), "amazon")
        self.assertEqual(datasets.site_of("browsing_2024_all_jobs.json"), "all_jobs")

    def test_get_and_post_of_a_payload_are_one_group(self):
        get, post = datasets.payload_requests("' or 1=1 --")
        self.assertEqual(datasets.payload_of(get), datasets.payload_of(post))
        self.assertEqual(post["headers"]["Content-Type"], "application/x-www-form-urlencoded")

    def test_split_is_stable(self):
        self.assertEqual(datasets.unit("split", "site:amazon"), datasets.unit("split", "site:amazon"))
        self.assertNotEqual(datasets.unit("split", "site:amazon"), datasets.unit("split", "site:ebay"))

    def test_cases(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "gzip.json").write_text(json.dumps({"label": 1, "category": "bypass", "requests": [
                {"method": "post", "url": "/x", "headers": {"A": 1}, "data": {"k": "v"}}]}), "utf-8")
            (s,) = datasets.cases(d)
            self.assertEqual((s["label"], s["method"], s["data"], s["headers"]), (1, "POST", '{"k": "v"}', {"A": "1"}))

    def test_cases_are_split_by_payload(self):
        """the GET and the POST of one payload are one group, so the model is checked on the payloads it did
        not see; before, the group was the file, and every case file fell into the test part"""
        with tempfile.TemporaryDirectory() as d:
            Path(d, "fuzzing.json").write_text(json.dumps({"label": 1, "category": "fuzzing", "requests": [
                {"method": "GET", "url": "/?p=a", "headers": {}, "data": ""},
                {"method": "POST", "url": "/", "headers": {}, "data": "p=a"}]}), "utf-8")
            samples = list(datasets.cases(d))
            self.assertEqual(len({s["group"] for s in samples}), 1)

    def test_registry_payloads(self):
        """the registry of the payloads: every payload is an attack, in GET and in POST, and the class and the
        file of the payload are the group"""
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d, "SQL Injection")
            folder.mkdir()
            (folder / "generic.txt").write_text("' OR 1=1\n", "utf-8")
            samples = list(datasets.registry_payloads(d))
            self.assertEqual(len(samples), 2)
            self.assertEqual({s["method"] for s in samples}, {"GET", "POST"})
            self.assertTrue(all(s["label"] == 1 for s in samples))
            self.assertTrue(all(s["category"] == "SQL Injection" for s in samples))
            self.assertEqual(len({s["group"] for s in samples}), 1)


class CalibrationTest(unittest.TestCase):
    """the calibration of the threshold: the cut of the score that keeps TNR above the floor, and the choice
    of the cut that spends the budget of the false blocks on the detection"""

    def test_tnr_floor_and_ties_use_all_requests(self):
        from sweep import operating_point
        rows = [(0, score) for score in range(100)] + [(1, 99), (1, 100), (1, -math.inf)]
        point = operating_point(rows, 0.99)
        self.assertEqual((point["cut"], point["tn"], point["fp"], point["fn"]), (99, 99, 1, 1))
        self.assertAlmostEqual(point["accuracy"], 101 / 103)
        self.assertFalse(point["meets_targets"])
        tied = operating_point([(0, 6)] * 100 + [(1, 6)], 0.99)
        self.assertEqual((tied["tp"], tied["fp"]), (0, 0))

    def test_best_utility_spends_false_blocks_on_detection(self):
        from sweep import best_utility
        # 95 legitimate at 10 and 5 at 65; 60 attacks at 60 and 40 at 90. Dropping the cut to 60 blocks
        # all 100 attacks but also the 5 legitimate at 65; keeping it at 90 blocks 40 attacks, no legitimate.
        rows = [(0, 10)] * 95 + [(0, 65)] * 5 + [(1, 60)] * 60 + [(1, 90)] * 40
        greedy = best_utility(rows, 0.90, 0.0)
        self.assertEqual((greedy["cut"], greedy["tp"], greedy["fp"]), (60, 100, 5))
        careful = best_utility(rows, 0.90, 100.0)
        self.assertEqual((careful["cut"], careful["tp"], careful["fp"]), (90, 40, 0))
        floor = best_utility(rows, 0.99, 0.0)
        self.assertGreaterEqual(floor["tnr"], 0.99)
        self.assertEqual((floor["tp"], floor["fp"]), (40, 0))


class RequestWeightsTest(unittest.TestCase):
    def test_balance_only_observed_requests(self):
        from sweep import request_weights
        # 2 observed attacks, one invisible attack, and two legitimate requests with 1 and 3 feature rows.
        labels = [1, 1, 0, 0, 0, 0]
        row_counts = [1, 1, 1, 3, 3, 3]
        weights = request_weights(labels, row_counts, 2, 2)
        self.assertEqual(weights, [1.0, 1.0, 1.0, 1 / 3, 1 / 3, 1 / 3])
        self.assertEqual(sum(weights[:2]), sum(weights[2:]))


class PayloadRegistryTest(unittest.TestCase):
    """the registry of the payloads: the noise of the lists of the scanners is dropped, the attacks stay"""

    def test_attacks_stay(self):
        from payload_registry import normalize, usable_payload
        for payload in ("UNION/**/SELECT 1", "' or 1=1 --", "<script>alert(1)>", "../../../etc/passwd",
                        "' AND 1=1 OR 2=2", "${jndi:ldap://x}", "eval($_POST[x])", "..;/admin"):
            self.assertTrue(usable_payload(normalize(payload)), payload)

    def test_noise_is_dropped(self):
        from payload_registry import normalize, usable_payload, is_comment_or_noise
        for noise in ("'", '"', "#", ";", "--", "/*", "a", "1", "()", "=="):
            self.assertFalse(usable_payload(normalize(noise)), noise)
        self.assertTrue(is_comment_or_noise("# a comment"))
        self.assertTrue(is_comment_or_noise("ACTIVE - SQL Injection"))

    def test_traversal_of_a_path_stays(self):
        """the traversal of a path holds neither a letter nor a digit, but it is an attack"""
        from payload_registry import normalize, usable_payload
        for payload in ("../../../../", "/../", "..\\..\\..\\"):
            self.assertTrue(usable_payload(normalize(payload)), payload)

    def test_examples_of_credentials_are_dropped(self):
        from payload_registry import normalize, usable_payload
        # the examples of the credentials of a cloud are not payloads, and a scanner of secrets takes them for
        # the real ones; the keys are written here apart, so the scanner of the repository does not see them
        self.assertFalse(usable_payload(normalize("ASIA" + "QNZGKIQY56JQ7WML")))
        self.assertFalse(usable_payload(normalize("AKIA" + "IOSFODNN7EXAMPLE")))

    def test_the_file_of_the_list_is_the_session(self):
        """a list of a fuzzer is one session: model/replay.py sends it from one source over one connection, and
        the agent sees the behavior of that client (docs/MODEL.md)"""
        from payload_registry import build
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d, "repo", "FuzzLists")
            folder.mkdir(parents=True)
            (folder / "dirs.txt").write_text("../../etc/passwd\n' or 1=1 --\n", "utf-8")
            samples = list(build(Path(d), None, "get"))
            self.assertEqual({s["session"] for s in samples}, {"payloads:repo/FuzzLists/dirs.txt"})
            self.assertEqual(len(samples), 2)

    def test_the_code_blocks_of_the_documents_are_payloads(self):
        """the collections keep many payloads in the code blocks of their documents (README.md), not in .txt"""
        from urllib.parse import parse_qs, urlsplit
        from payload_registry import build
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d, "repo", "Server Side Template Injection")
            folder.mkdir(parents=True)
            (folder / "README.md").write_text(
                "# Template injection\nprose before\n```\n{{7*7}}\n{{config.items()}}\n```\nprose after\n",
                "utf-8")
            samples = list(build(Path(d), None, "get"))
            self.assertEqual({s["category"] for s in samples}, {"Template_Injection"})
            values = {parse_qs(urlsplit(s["url"]).query)["p"][0] for s in samples}
            self.assertEqual(values, {"{{7*7}}", "{{config.items()}}"})

    def test_the_path_lists_are_sent_as_url_paths(self):
        """dirbuster and the toplist ask for paths of the site, not for values of one endpoint: the window of the
        behavior sees the paths and the 404 of the upstream; the payload lists stay query values"""
        from payload_registry import build
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d, "repo", "FuzzLists")
            folder.mkdir(parents=True)
            (folder / "dirbuster-quick.txt").write_text("/admin\n/login\n", "utf-8")
            (folder / "sqli.txt").write_text("' OR 1=1\n", "utf-8")
            samples = list(build(Path(d), None, "get"))
            paths = {s["url"] for s in samples if s["session"].endswith("dirbuster-quick.txt")}
            self.assertEqual(paths, {"/admin", "/login"})
            self.assertTrue(all(s["method"] == "GET" for s in samples if s["session"].endswith("dirbuster-quick.txt")))
            self.assertTrue(all(s["url"].startswith("/?p=") for s in samples if s["session"].endswith("sqli.txt")))

    def test_the_pages_of_the_training_site_are_the_paths_of_the_legit_sessions(self):
        """the upstream of the training answers 200 to the paths of the legitimate sessions (the sent path,
        decoded by the server) and 404 to the rest"""
        from upstream_paths import paths_of
        samples = [
            {"label": 0, "url": "/a/b?x=1"},
            {"label": 0, "url": "/x%20y"},
            {"label": 0, "url": "//index.php?com=event"},
            {"label": 1, "url": "/attack"},
        ]
        self.assertEqual(paths_of(samples), {"/", "/a/b", "/x y", "//index.php"})


class NumericFeatureTest(unittest.TestCase):
    """the numerical features of a value (the agent adds them, the model learns their weight)"""

    def test_the_pattern_of_the_features(self):
        from waapmodel import NUMERIC_FEATURE
        for name in ("len_16_", "words_4_", "specials_8_", "entropy_24_", "run_32_", "digits_30_"):
            self.assertTrue(NUMERIC_FEATURE.match(name), name)
        for name in ("sqli_generic", "probing", "repetition", "length_16"):
            self.assertFalse(NUMERIC_FEATURE.match(name), name)


@unittest.skipUnless(HAVE_SCIPY, "numpy and scipy are needed (model/requirements.txt)")
class TrainingCycleTest(unittest.TestCase):
    """The cycle on synthetic traffic: the stock agent's run, training, the new model's run, the gate."""

    def test_the_numeric_features_count_towards_the_number_of_the_features(self):
        """the agent counts every word of the model in the number of the non-zero features (WaapScores.cc:
        coefArray holds the numerical features too), so the trainer counts them the same way"""
        import math
        from train import Data
        base = Model({}, {"intercept": 0.0, "log_nnz_coef": 1.0})
        data = Data(base)
        indptr, indices, offset, nnz = data.build([
            (["sqli_generic", "len_16_", "words_4_", "specials_8_"], []),
            (["sqli_generic", "xss", "cmd"], []),
        ])
        self.assertEqual(len(nnz), 2)
        # the first value has one word and three numerical features, the second three words
        self.assertAlmostEqual(nnz[0], math.log(1 + 3 + 0 + 1))
        self.assertAlmostEqual(nnz[1], math.log(3 + 0 + 0 + 1))
        # the numerical features are columns of their own
        self.assertIn("len_16_", data.index)
        self.assertIn("specials_8_", data.index)

    def test_the_weights_of_the_agent_are_fixed_offsets(self):
        """the words whose weight the agent sets itself (WaapScores.cc) are not fit by the trainer, they go into
        the fixed offset as the agent adds them (ModelFeatures.h, waapmodel.py)"""
        import math
        from train import Data
        base = Model({}, {"intercept": 0.0, "log_nnz_coef": 1.0})
        data = Data(base)
        indptr, indices, offset, nnz = data.build([
            (["code_call", "bhw_scan", "sqli_generic", "len_16_"], []),
        ])
        self.assertAlmostEqual(offset[0], 16.0 + 20.0)
        self.assertNotIn("code_call", data.index)
        self.assertNotIn("bhw_scan", data.index)
        self.assertIn("sqli_generic", data.index)
        self.assertIn("len_16_", data.index)
        # all four features are in the coefArray of the agent and count in log_nnz
        self.assertAlmostEqual(nnz[0], math.log(4 + 1))

    def test_cycle(self):
        self.cycle(linear=False)

    def test_cycle_from_a_linear_base(self):
        """the base model of the image is linear (the advanced model): the training starts from it"""
        doc = self.cycle(linear=True)
        entries = Model.from_scores(doc["waap_scores"]).entries
        # a feature the training part never shows keeps the base model's weight
        self.assertEqual(entries["unseen"]["coef"], 1.25)
        self.assertNotIn("license", doc.get("waap_scores", {}))
        self.assertEqual(doc["license"], "terms")

    def cycle(self, linear):
        import evaluate
        import train

        rng = random.Random(1)
        attack_kw = ["<script", "alert(", "union", "select", "../", "/etc/passwd"]
        benign_kw = ["select", "or", "--", "'", "../"]
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            base = {"model_version": "Simple model, V1.0", "waap_signatures": {"x": 1}, "waap_scores": {
                "keyword_data": [{"key": k, "value": kd(1, score=5.0)} for k in set(attack_kw + benign_kw)]
                + [{"key": "union select", "value": kd(3, score=9.0)}],
                "keyword_stats": {"false_positives": 10, "true_positives": 20}}}
            if linear:
                base = {"model_version": "Advanced model, V2.0", "license": "terms", "waap_signatures": {"x": 1},
                        "waap_scores": {"version": 1, "scorePools": [{"key": "base_scores", "value": {
                            "keyword_data": [{"key": k, "value": kd(1, 0.5)} for k in set(attack_kw + benign_kw)]
                            + [{"key": "union select", "value": kd(3, 0.8)}, {"key": "unseen", "value": kd(1, 1.25)}],
                            "keyword_stats": {"false_positives": 10, "true_positives": 20, "intercept": -2.0,
                                              "log_nnz_coef": 0.0}}}]}}
            (d / "waap.data").write_text(json.dumps(base), "utf-8")
            samples, dump, verdicts = [], [], []
            for i in range(600):
                label = 1 if i % 3 == 0 else 0
                sid = f"s{i:04d}"
                group = f"g{i}"
                split = "test" if datasets.unit("split", group) < 0.3 else "train"
                samples.append({"id": sid, "label": label, "split": split, "source": "synthetic",
                                "category": "c", "group": group})
                pool = attack_kw if label else benign_kw
                kws = sorted(set(rng.sample(pool, rng.randint(1, 3))))
                combos = [f"{a} {b}" for a, b in zip(kws, kws[1:])]
                # the stock model: blocks on any two keywords, also many legitimate requests
                score = 2.5 * len(kws)
                dump.append({"sample": sid, "keywords": kws, "combinations": combos, "score": score,
                             "location": "url", "pool": "base_scores"})
                verdicts.append({"id": sid, "status": 403 if score >= 5 else 200, "blocked": score >= 5})
            write = lambda p, rows: p.write_text("".join(json.dumps(r) + "\n" for r in rows), "utf-8")  # noqa: E731
            write(d / "samples.jsonl", samples)
            (d / "dump").mkdir()
            write(d / "dump" / "1.jsonl", dump)
            write(d / "stock.jsonl", verdicts)

            with contextlib.redirect_stderr(io.StringIO()):
                train.main(["--samples", str(d / "samples.jsonl"), "--dump", str(d / "dump"), "--verdicts",
                            str(d / "stock.jsonl"), "--base", str(d / "waap.data"), "--name", "test",
                            "--out", str(d / "out")])
            doc = json.loads((d / "out" / "waap.data").read_text("utf-8"))
            self.assertEqual(doc["model_version"], "NginxionS test")
            self.assertEqual(doc["waap_signatures"], {"x": 1})
            card = json.loads((d / "out" / "model-card.json").read_text("utf-8"))
            self.assertAlmostEqual(card["threshold"]["max_score"], 5.0)
            self.assertEqual(card["threshold"]["explains_stock_verdicts"], 1.0)
            special = [i for i in doc["waap_scores"]["scorePools"][0]["value"]["keyword_data"]
                       if i["key"] == "union select"]
            self.assertEqual(special[0]["value"]["coef"], waapmodel.DEFAULT_COMBI_COEF)

            # the new model's run: the agent scores with the new model (as the feature dump of the agent would write it)
            model = Model.from_scores(doc["waap_scores"])
            t = card["threshold"]["max_score"]
            dump2, verdicts2 = [], []
            for r in dump:
                score = model.score(r["keywords"], r["combinations"])
                dump2.append({**r, "score": round(score, 6)})
                verdicts2.append({"id": r["sample"], "status": 200, "blocked": score >= t})
            (d / "dump2").mkdir()
            write(d / "dump2" / "1.jsonl", dump2)
            write(d / "new.jsonl", verdicts2)
            args = ["--samples", str(d / "samples.jsonl"), "--stock", str(d / "stock.jsonl"), "--candidate",
                    str(d / "new.jsonl"), "--dump", str(d / "dump2"), "--stock-dump", str(d / "dump"), "--model", str(d / "out" / "waap.data"),
                    "--card", str(d / "out" / "model-card.json"), "--out", str(d / "metrics.json"),
                    "--requests", str(d / "requests.jsonl")]
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as ok:
                evaluate.main(args)
            result = json.loads((d / "metrics.json").read_text("utf-8"))
            self.assertEqual(ok.exception.code, 0, result["checks"])
            self.assertEqual(result["parity"]["share"], 1.0)
            self.assertGreaterEqual(result["candidate"]["balanced_accuracy"],
                                    result["stock"]["balanced_accuracy"] - 0.001)
            rows = [json.loads(line) for line in (d / "requests.jsonl").read_text("utf-8").splitlines()]
            self.assertEqual(len(rows), sum(1 for s in samples if s["split"] == "test"))
            self.assertEqual({row["label"] for row in rows}, {0, 1})
            self.assertTrue(all("stock" in row and "new" in row for row in rows))

            # an agent that reads the model differently fails the gate, whatever the numbers
            write(d / "dump2" / "1.jsonl", [{**r, "score": r["score"] / 2} for r in dump2])
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as bad:
                evaluate.main(args)
            self.assertEqual(bad.exception.code, 1)
            return doc


if __name__ == "__main__":
    unittest.main()
