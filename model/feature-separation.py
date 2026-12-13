#!/usr/bin/env python3
"""Checks how the numerical features of a value (the agent adds them, model/, docs/MODEL.md) tell a payload of a
fuzzing list from the value of the normal traffic. The model learns the weight of every bucket from the traffic of
the organization, so the buckets have to carry the difference: a bucket that is as common in the payloads as in
the normal traffic is of no use to the model.

  python3 model/feature-separation.py --payloads /tmp/opencode/payloads5.jsonl --legit /tmp/opencode/legit_values.json
"""

import argparse
import collections
import json
import math
import urllib.parse
from pathlib import Path

LEN_BUCKETS = [4, 8, 16, 32, 64, 128, 256, 512, 1024]
WORD_BUCKETS = [1, 2, 4, 8, 16, 32, 64]
SPECIAL_BUCKETS = [5, 10, 20, 35, 50, 70, 90]
ENTROPY_BUCKETS = [8, 12, 16, 20, 24, 28, 32, 40]
RUN_BUCKETS = [4, 8, 16, 32, 64, 128, 256]
DIGIT_BUCKETS = [5, 15, 30, 50, 70, 90]


def bucket_of(buckets, value):
    i = 0
    while i + 1 < len(buckets) and value >= buckets[i]:
        i += 1
    return i


def features_of(value, words_count):
    """the features of a value, the same way the agent computes them (NumericFeatures.cc)"""
    out = []
    out.append("len_" + str(LEN_BUCKETS[bucket_of(LEN_BUCKETS, len(value))]))
    if words_count > 0:
        out.append("words_" + str(WORD_BUCKETS[bucket_of(WORD_BUCKETS, words_count)]))
    if not value:
        return out
    specials = sum(1 for c in value if not c.isalnum() and not c.isspace())
    out.append("specials_" + str(SPECIAL_BUCKETS[bucket_of(SPECIAL_BUCKETS, specials * 100 // len(value))]))
    counts = collections.Counter(value)
    entropy = -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())
    out.append("entropy_" + str(ENTROPY_BUCKETS[bucket_of(ENTROPY_BUCKETS, int(entropy * 4))]))
    longest = 0
    current = 0
    prev = None
    for c in value:
        current = current + 1 if c == prev else 1
        prev = c
        longest = max(longest, current)
    if longest >= 4:
        out.append("run_" + str(RUN_BUCKETS[bucket_of(RUN_BUCKETS, longest)]))
    digits = sum(1 for c in value if c.isdigit())
    out.append("digits_" + str(DIGIT_BUCKETS[bucket_of(DIGIT_BUCKETS, digits * 100 // len(value))]))
    return out


def words_count(value):
    """the number of the words of a value, the way the agent counts them (a word starts with a letter)"""
    n = 0
    prev_alpha = False
    for c in value:
        alpha = c.isalpha()
        if alpha and not prev_alpha:
            n += 1
        prev_alpha = alpha
    return n


def payloads_of(path, limit):
    out = []
    seen = set()
    for line in open(path, encoding="utf-8"):
        s = json.loads(line)
        if s.get("method") != "GET":
            continue
        q = urllib.parse.urlsplit(s["url"]).query
        p = urllib.parse.unquote_plus(q[2:]) if q.startswith("p=") else urllib.parse.unquote(q)
        if not p or p in seen:
            continue
        seen.add(p)
        out.append(p)
        if len(out) >= limit:
            break
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--payloads", required=True, help="the registry of the payloads (jsonl)")
    ap.add_argument("--legit", required=True, help="the values of the normal traffic (json)")
    ap.add_argument("--limit", type=int, default=40000)
    ap.add_argument("--out", help="the report (json)")
    args = ap.parse_args()

    fuzz = payloads_of(args.payloads, args.limit)
    legit = [v for v in json.load(open(args.legit, encoding="utf-8")) if v.strip()][: args.limit]

    fz = collections.Counter()
    lg = collections.Counter()
    for v in fuzz:
        fz.update(features_of(v, words_count(v)))
    for v in legit:
        lg.update(features_of(v, words_count(v)))

    names = sorted(set(fz) | set(lg))
    rows = []
    for n in names:
        f, l = fz[n], lg[n]
        # the share of the payloads with the feature against the share of the normal traffic with it
        ratio = (f / max(len(fuzz), 1)) / max(l / max(len(legit), 1), 1e-9)
        rows.append({"name": n, "fuzz": f, "legit": l, "ratio": round(ratio, 3)})
    rows.sort(key=lambda r: -r["ratio"])

    print(f"payloads: {len(fuzz)}, values of the normal traffic: {len(legit)}")
    print(f"{'признак':22} {'в атаках':>10} {'в обычном':>10} {'отношение':>10}")
    for r in rows:
        if r["fuzz"] + r["legit"] < 20:
            continue
        print(f"{r['name']:22} {r['fuzz']:10} {r['legit']:10} {r['ratio']:10.2f}")
    if args.out:
        Path(args.out).write_text(json.dumps({"features": rows}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
