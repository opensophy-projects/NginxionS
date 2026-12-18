#!/usr/bin/env python3
"""What the agent finds in the requests of the "fuzzing" set (model/cases/fuzzing.json): the keywords and the
combinations of every value, as the feature dump of the agent writes them (docs/MODEL.md).

The dump is what the agent itself found, so this is the same view of the requests as the trainer has. The
signatures of the model (waap.data) are applied as the agent applies them: the words of the list of the
signatures, the pairs of neighbouring words, the preconditions.

  python3 model/what-agent-sees.py --cases model/cases/fuzzing.json
  python3 model/what-agent-sees.py --cases model/cases/fuzzing.json --model openappsec/agent/.../waap.data
"""

import argparse
import json
import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

# the values of a request the agent scans: the path, the query, the headers, the body
CONTEXTS = ("path", "query", "header", "body")


def load_signatures(path):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    return doc["waap_signatures"]


def compile_words(sig):
    """the words of the signatures: {name: regex}"""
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
    """the keywords of a value: the names of the words whose regex matches it"""
    found = []
    for name, rx in words:
        if rx.search(text):
            found.append(name)
    return found


def combinations(found):
    """the pairs of neighbouring words of a value: the agent pairs them in the order it found them"""
    return [f"{a} {b}" for a, b in zip(found, found[1:])]


def values_of(sample):
    """the values of a request: (context, value)"""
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
    ap.add_argument("--show", action="store_true", help="print every value with its keywords")
    args = ap.parse_args(argv)

    sig = load_signatures(args.model)
    words = compile_words(sig)

    doc = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    requests = doc.get("requests", [])
    total_values = with_words = empty = 0
    misses = []
    for i, sample in enumerate(requests):
        found_any = False
        for context, value in values_of(sample):
            total_values += 1
            found = find_words(words, value)
            if found:
                with_words += 1
                found_any = True
                if args.show:
                    print(f"[{i}] {context}: {value[:100]!r}\n    keywords: {found}")
                    combos = combinations(found)
                    if combos:
                        print(f"    pairs: {combos}")
            else:
                empty += 1
                if args.show:
                    print(f"[{i}] {context}: {value[:100]!r}\n    keywords: none")
        if not found_any:
            misses.append(i)

    print(f"\nrequests: {len(requests)}")
    print(f"values:   {total_values} (with keywords: {with_words}, without: {empty})")
    print(f"requests without a single keyword: {len(misses)}")
    if misses:
        print(f"  indices: {misses}")
        for i in misses:
            sample = requests[i]
            print(f"  [{i}] {sample.get('method')} {str(sample.get('url'))[:120]}")
            data = sample.get("data") or ""
            if data:
                print(f"       body: {str(data)[:120]}")


if __name__ == "__main__":
    main()
