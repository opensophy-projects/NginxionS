#!/usr/bin/env python3
"""The score the agent would give the values of the requests of a set: the model of the image (waap.data) and
the model of the agent, computed as the agent computes it (model/waapmodel.py).

The threshold of the policy is not known here, so the script prints the score of every value and the share
of the values above the usual thresholds (the confidence of the policy: high = 7, critical = 8).

  python3 model/what-agent-sees.py --score --model openappsec/agent/.../waap.data
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from waapmodel import Model, load_waap_data  # noqa: E402

CONTEXTS = ("path", "query", "header", "body")


def compile_words(sig):
    out = []
    for pattern in sig.get("words_regex_list", []):
        m = re.match(r"\(\?P<([^>]+)>(.*)\)$", pattern)
        if not m:
            continue
        try:
            out.append((m.group(1), re.compile(m.group(2), re.IGNORECASE)))
        except re.error:
            continue
    return out


def find_words(words, text):
    return [name for name, rx in words if rx.search(text)]


def values_of(sample):
    import urllib.parse
    out = []
    url = sample.get("url") or "/"
    parts = urllib.parse.urlsplit(url)
    if parts.path:
        out.append(("path", urllib.parse.unquote(parts.path)))
    if parts.query:
        out.append(("query", urllib.parse.unquote(parts.query)))
    for name, value in (sample.get("headers") or {}).items():
        out.append(("header", f"{name}: {value}"))
    data = sample.get("data") or ""
    if isinstance(data, str):
        out.append(("body", data))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", required=True)
    ap.add_argument("--model", default="openappsec/agent/components/security_apps/waap/resources/waap.data")
    ap.add_argument("--threshold", type=float, default=7.0, help="the confidence of the policy (default 7)")
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args(argv)

    doc = load_waap_data(args.model)
    sig = doc["waap_signatures"]
    words = compile_words(sig)
    model = Model.from_scores(doc["waap_scores"])

    cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    requests = cases.get("requests", [])

    below = 0
    per_request = []
    for i, sample in enumerate(requests):
        best = 0.0
        best_value = ""
        for context, value in values_of(sample):
            found = find_words(words, value)
            if not found:
                continue
            combos = [f"{a} {b}" for a, b in zip(found, found[1:])]
            score = model.score(found, combos)
            if args.show:
                print(f"[{i}] {context}: score {score:.3f}  {value[:80]!r}")
            if score > best:
                best, best_value = score, value
        per_request.append((i, best, best_value))
        if best < args.threshold:
            below += 1

    print(f"\nmodel: {doc.get('model_version')} (linear: {model.linear})")
    print(f"threshold: {args.threshold}")
    print(f"requests: {len(requests)}, below the threshold: {below}")
    for i, score, value in per_request:
        if score < args.threshold:
            print(f"  [{i}] score {score:.3f}  {value[:100]!r}")


if __name__ == "__main__":
    main()
