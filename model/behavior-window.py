#!/usr/bin/env python3
"""Checks what the window of the behavior of a client (the agent, BehaviorWindow.cc) sees in the traffic of the
fuzzing lists and in the traffic of the real sites.

The indicators of the window (the number of the different paths, the share of the answers 404, the absence of the
files of the site) are the words of the model, and the model weighs them as any other word (model/, docs/MODEL.md).
The question of this script: how often a fuzzer gets an indicator and how often an ordinary client does.

  python3 model/behavior-window.py --fuzz payloads.jsonl --legit legit_values.json
"""

import argparse
import json
import random
import sys
import urllib.parse
from collections import Counter
from pathlib import Path

PATH_BUCKETS = [5, 10, 20, 50, 100, 200, 500]
NOTFOUND_BUCKETS = [3, 5, 10, 20, 50, 100]


def bucket_of(buckets, value):
    i = 0
    while i + 1 < len(buckets) and value >= buckets[i]:
        i += 1
    return buckets[i]


def indicators_of(window):
    """the indicators of a window of the requests: the same as the agent computes them (BehaviorWindow.cc)"""
    out = []
    paths = {p for p, _ in window}
    distinct = len(paths)
    if distinct >= PATH_BUCKETS[1]:
        out.append("bhw_paths_" + str(bucket_of(PATH_BUCKETS, distinct)))
    not_found = sum(1 for _, s in window if s in (404, 400, 403))
    total = len(window)
    if total >= 5 and not_found * 2 >= total:
        out.append("bhw_notfound_" + str(bucket_of(NOTFOUND_BUCKETS, not_found)))
    statics = sum(1 for p, _ in window if p.endswith((".css", ".js", ".png", ".jpg", ".svg", ".woff2")))
    if total >= 10 and statics == 0:
        out.append("bhw_nostatic")
    return out


def read_fuzz(path):
    """the payloads of the registry: every payload is a request to a path of its own (the fuzzer tries them all)"""
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            item = json.loads(line)
            if item.get("method") != "GET":
                continue
            q = urllib.parse.urlsplit(item["url"]).query
            p = urllib.parse.unquote_plus(q[2:]) if q.startswith("p=") else urllib.parse.unquote(q)
            out.append(("/" + p[:80].replace("\n", "n").replace("\r", "r"), 404))
    return out


def read_legit(path):
    """the values of the normal traffic: the paths of a site are few and repeat"""
    out = []
    for line in open(path, encoding="utf-8"):
        for v in json.loads(line):
            if not isinstance(v, str) or not v.strip():
                continue
            out.append(("/" + v[:80].replace("\n", "n").replace("\r", "r"), 200))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fuzz", required=True, help="the registry of the payloads (jsonl)")
    ap.add_argument("--legit", required=True, help="the values of the normal traffic (json)")
    ap.add_argument("--window", type=int, default=30, help="the requests of the window")
    ap.add_argument("--clients", type=int, default=200, help="how many clients are simulated")
    ap.add_argument("--out", help="the report (json)")
    args = ap.parse_args(argv)

    fuzz = read_fuzz(args.fuzz)
    legit = read_legit(args.legit)
    rng = random.Random(7)

    rows = []
    for name, items in (("fuzzers", fuzz), ("normal", legit)):
        counter = Counter()
        for _ in range(args.clients):
            start = rng.randrange(0, max(1, len(items) - args.window))
            chunk = items[start:start + args.window]
            if len(chunk) < 5:
                continue
            counter.update(indicators_of(chunk))
        total = max(sum(counter.values()), 1)
        for indicator, count in counter.items():
            rows.append((count / total, indicator, name, count))

    print(f"{'индикатор':22} {'у фазеров':>10} {'у обычных':>10}")
    by_indicator = {}
    for ratio, indicator, group, count in rows:
        by_indicator.setdefault(indicator, {})[group] = (ratio, count)
    for indicator in sorted(by_indicator):
        f = by_indicator[indicator].get("fuzzers", (0, 0))
        g = by_indicator[indicator].get("normal", (0, 0))
        print(f"{indicator:22} {f[0]:10.2f} {g[0]:10.2f}   (фазеров {f[1]}, обычных {g[1]})")

    if args.out:
        Path(args.out).write_text(
            json.dumps(
                [{"name": i, "fuzz": v.get("fuzzers"), "normal": v.get("normal")} for i, v in by_indicator.items()],
                indent=1,
            ),
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
