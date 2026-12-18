#!/usr/bin/env python3
"""What the model of the agent sees in the registry of the payloads: the share of the payloads of every class
that the agent finds any keyword in, and the share it scores above the threshold of the policy.

A payload the agent finds no keyword in is invisible to any model over these features: it needs a signature
or a change of the parsing, not a better weight. The report tells which class needs what.

  python3 model/registry-coverage.py --registry training/payload-registry --model openappsec/.../waap.data
"""

import argparse
import json
import re
import sys
import urllib.parse
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from waapmodel import Model, load_waap_data  # noqa: E402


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


def values_of(payload):
    """the values of a request with the payload: the query and the body"""
    quoted = urllib.parse.quote(payload).replace("%25", "%")
    return ["/?p=" + quoted, "p=" + quoted]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--registry", required=True)
    ap.add_argument("--model", default="openappsec/agent/components/security_apps/waap/resources/waap.data")
    ap.add_argument("--threshold", type=float, default=7.0, help="the confidence of the policy (default 7)")
    ap.add_argument("--limit", type=int, default=0, help="the payloads of a file to check (0: all)")
    ap.add_argument("--show", type=int, default=0, help="how many examples of the invisible payloads to print")
    args = ap.parse_args(argv)

    doc = load_waap_data(args.model)
    sig = doc["waap_signatures"]
    words = compile_words(sig)
    model = Model.from_scores(doc["waap_scores"])

    stats = defaultdict(lambda: {"total": 0, "with_keywords": 0, "above": 0})
    examples = defaultdict(list)

    for path in sorted(Path(args.registry).glob("*/*.txt")):
        if path.parent.name == "dictionaries":
            continue
        cls = path.parent.name
        lines = [l for l in path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
        if args.limit:
            lines = lines[: args.limit]
        for payload in lines:
            best = 0.0
            found_any = False
            for value in values_of(payload):
                found = [name for name, rx in words if rx.search(value)]
                if not found:
                    continue
                found_any = True
                combos = [f"{a} {b}" for a, b in zip(found, found[1:])]
                best = max(best, model.score(found, combos))
            stats[cls]["total"] += 1
            if found_any:
                stats[cls]["with_keywords"] += 1
            if best >= args.threshold:
                stats[cls]["above"] += 1
            elif len(examples[cls]) < args.show:
                examples[cls].append((payload[:90], round(best, 2), found_any))

    print(f"model: {doc.get('model_version')}  threshold: {args.threshold}")
    print(f"{'CLASS':32} {'PAYLOADS':>9} {'WITH KW':>8} {'BLOCKED':>8}  share of the blocked")
    total = {"total": 0, "with_keywords": 0, "above": 0}
    for cls in sorted(stats):
        s = stats[cls]
        for k in total:
            total[k] += s[k]
        share = s["above"] / s["total"] if s["total"] else 0
        print(f"{cls:32} {s['total']:9} {s['with_keywords']:8} {s['above']:8}  {share:6.1%}")
    share = total["above"] / total["total"] if total["total"] else 0
    print(f"{'TOTAL':32} {total['total']:9} {total['with_keywords']:8} {total['above']:8}  {share:6.1%}")
    if args.show:
        print("\nthe payloads the model does not block:")
        for cls in sorted(examples):
            for payload, score, found in examples[cls]:
                print(f"  {cls}: score {score} keywords={'yes' if found else 'NO'}  {payload!r}")


if __name__ == "__main__":
    main()
