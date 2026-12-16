#!/usr/bin/env python3
"""Builds the labelled request set for training and evaluating the WAF model (docs/MODEL.md).

Sources (each request keeps its source, category and group):
  wcp-legit      legitimate.zip of the WAF Comparison Project: browsing sessions of real sites (label 0)
  wcp-malicious  malicious.zip of the WAF Comparison Project: the true positives of mgm-web-attack-payloads,
                 sent as GET ?p= and as POST p= (label 1)
  mgm-fp         false-positives.txt of mgm-web-attack-payloads: harmless text that looks like attacks, sent the
                 same two ways (label 0)
  cases          model/cases/*.json: our own requests (bypasses we met, benign traffic of our users), each with
                 its label

The split into train and test is by group, never by request: a site (all sessions of it), a payload (its GET and
POST form), a case file. The test part therefore holds sites and payloads the model has never seen: the metric is
what the model does on new traffic, not how well it remembers.

Every request also carries a session: the file of a recorded site (one browsing session), the file of a list of
attacks (one fuzzer), one false positive or one case payload. model/replay.py sends a whole session from one source
over one keep-alive connection, so the agent sees the behavior of that client (waap_clib/BehaviorWindow.cc) and
can ban it (waap_clib/SourceBan.cc); the split stays by group: a session may hold both the training and the test
payloads of a list.

The registry of the payloads (training/payload-registry) can be added: every payload of it is sent as an attack
in GET and in POST (--registry). The payloads of a class are a group, so the model is checked on the classes it
has never seen.

  python3 model/datasets.py --legit legitimate.zip --malicious malicious.zip --mgm <dir> --out samples.jsonl
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.parse
import zipfile
from pathlib import Path

SEED = "nginxions-model-v1"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:105.0) Gecko/20100101 Firefox/105.0"


def unit(*parts):
    """A stable number in [0, 1) for the parts: the same on every run and every machine."""
    digest = hashlib.sha256("\x1f".join((SEED, *map(str, parts))).encode()).digest()
    return int.from_bytes(digest[:8], "big") / 2**64


def site_of(name):
    """browsing_2024_amazon_hl.json -> amazon: the variants of one site stay on one side of the split."""
    stem = Path(name).stem
    stem = re.sub(r"^browsing_\d{4}_", "", stem)
    return re.sub(r"_(hl|al|ni|mu)$", "", stem)


def request(method, url, headers, data):
    return {"method": method, "url": url, "headers": headers or {}, "data": data or ""}


def payload_requests(line):
    """The two forms the WAF Comparison Project sends a payload in."""
    quoted = urllib.parse.quote(line).replace("%25", "%")
    return [
        request("GET", f"/?p={quoted}", {"User-Agent": UA}, ""),
        request("POST", "/", {"User-Agent": UA, "Content-Type": "application/x-www-form-urlencoded"}, f"p={quoted}"),
    ]


def payload_of(sample):
    """The payload of a request of the malicious set (the value of p), for grouping its GET and POST form."""
    query = urllib.parse.urlsplit(sample["url"]).query if sample["method"] == "GET" else sample.get("data") or ""
    for part in str(query).split("&"):
        if part.startswith("p="):
            return part[2:]
    return json.dumps(sample, sort_keys=True)


def read_zip(path):
    """(member name, list of requests) of every JSON file of a WCP archive."""
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            with zf.open(info) as f:
                yield info.filename, json.load(f)


def legit(path, fraction):
    for name, items in read_zip(path):
        group = "site:" + site_of(name)
        for i, item in enumerate(items):
            if unit("legit", name, i) >= fraction:
                continue
            yield {"label": 0, "source": "wcp-legit", "category": Path(name).stem, "group": group,
                   "session": f"legit:{name}", **norm(item)}


def malicious(path):
    for name, items in read_zip(path):
        category = Path(name).stem
        for item in items:
            sample = norm(item)
            yield {"label": 1, "source": "wcp-malicious", "category": category,
                   "group": f"payload:{category}:{payload_of(sample)}", "session": f"malicious:{name}", **sample}


def mgm_false_positives(root):
    for path in sorted(Path(root).glob("*/false-positives.txt")):
        category = path.parent.name
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            for sample in payload_requests(line):
                yield {"label": 0, "source": "mgm-fp", "category": category, "group": f"fp:{category}:{line}",
                       "session": f"fp:{category}:{line}", **sample}


def cases(root):
    """model/cases/*.json: {"label": 0|1, "category": "...", "requests": [{method, url, headers, data}]}

    The split is by payload, not by request: the GET and the POST form of one payload stay together, and the
    payloads of one file are spread over the train and the test parts (a model that has seen every payload of
    the file in training proves nothing on it).
    """
    for path in sorted(Path(root).glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        for item in doc["requests"]:
            sample = norm(item)
            yield {"label": int(doc["label"]), "source": "cases", "category": doc.get("category", path.stem),
                   "group": f"case:{path.stem}:{payload_of(sample)}",
                   "session": f"case:{path.stem}:{payload_of(sample)}", **sample}


def registry_payloads(root, train_cap=0):
    """the registry of the payloads (training/payload-registry): every payload is sent as an attack, in GET and
    in POST; the class of the attack and the file of the payload are the group. The dictionaries (the words to
    try: the paths, the passwords) are not in the registry of the attacks: they are in its own folder, and a
    model must not learn that an ordinary path of a site is an attack.

    The registry is much bigger than the other sets of attacks, and the model learns better when the classes
    are near to each other: train_cap limits how many payloads of the registry go into the training part (the
    rest goes into the check part, where they measure the recall on the attacks the model did not see).
    """
    out = []
    for path in sorted(Path(root).glob("*/*.txt")):
        if path.parent.name == "dictionaries":
            # the words to try are not attacks (see the docstring)
            continue
        cls = path.parent.name
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            for sample in payload_requests(line):
                out.append({"label": 1, "source": "registry", "category": cls,
                            "group": f"registry:{cls}:{path.stem}:{hashlib.sha256(line.encode()).hexdigest()[:16]}",
                            "session": f"registry:{path.relative_to(root).as_posix()}", **sample})
    if train_cap and len(out) > train_cap:
        # every class keeps its share: the cap is on the whole registry, not on one class
        by_class = {}
        for sample in out:
            by_class.setdefault(sample["category"], []).append(sample)
        keep = []
        for cls in sorted(by_class):
            items = by_class[cls]
            share = max(1, round(train_cap * len(items) / len(out)))
            keep.extend(items[:share])
        out = keep
    return out

def payloads(path):
    """the registry of the payloads (model/payload_registry.py): unique attack payloads, in their GET and POST
    form; the group is the payload itself, so the two forms stay together"""
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = json.loads(line)
            yield {"label": int(s["label"]), "source": s["source"], "category": s["category"],
                   "group": s["group"], "session": s.get("session") or s["group"], **norm(s)}


def norm(item):
    data = item.get("data") or ""
    if not isinstance(data, str):
        data = json.dumps(data)
    headers = {str(k): str(v) for k, v in (item.get("headers") or {}).items()}
    return request(str(item.get("method") or "GET").upper(), str(item.get("url") or "/"), headers, data)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--legit", help="legitimate.zip of the WAF Comparison Project")
    ap.add_argument("--legit-fraction", type=float, default=0.15,
                    help="share of the legitimate requests taken (the traffic of the real sites is the base of "
                         "the model, but every request goes through the agent one by one and the dump of the "
                         "features grows to gigabytes: the whole set does not fit on the runner)")
    ap.add_argument("--malicious", help="malicious.zip of the WAF Comparison Project")
    ap.add_argument("--mgm", help="nuclei/payloads of mgm-web-attack-payloads (its false-positives.txt are taken)")
    ap.add_argument("--payloads", help="the registry of the payloads (model/payload_registry.py, label 1)")
    ap.add_argument("--registry", help="the registry of the payloads as a tree of files (training/payload-registry)")
    ap.add_argument("--registry-cap", type=int, default=0,
                    help="how many requests of the registry go into the training part (0: all of them)")
    ap.add_argument("--cases", default=str(Path(__file__).parent / "cases"), help="our own cases (model/cases)")
    ap.add_argument("--test-fraction", type=float, default=0.3, help="share of the groups held out for the test")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    sources = []
    if args.legit:
        sources.append(legit(args.legit, args.legit_fraction))
    if args.malicious:
        sources.append(malicious(args.malicious))
    if args.mgm:
        sources.append(mgm_false_positives(args.mgm))
    if args.payloads and Path(args.payloads).is_file():
        sources.append(payloads(args.payloads))
    if args.registry and Path(args.registry).is_dir():
        sources.append(registry_payloads(args.registry, args.registry_cap))
    if args.cases and Path(args.cases).is_dir():
        sources.append(cases(args.cases))

    counts = {}
    n = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for source in sources:
            for sample in source:
                sample["split"] = "test" if unit("split", sample["group"]) < args.test_fraction else "train"
                sample["id"] = f"s{n:07d}"
                n += 1
                key = (sample["source"], sample["split"])
                counts[key] = counts.get(key, 0) + 1
                out.write(json.dumps(sample, ensure_ascii=False) + "\n")
    for (source, split), count in sorted(counts.items()):
        print(f"{source:14} {split:5} {count}", file=sys.stderr)
    print(f"total {n}", file=sys.stderr)


if __name__ == "__main__":
    main()
