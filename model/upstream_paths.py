#!/usr/bin/env python3
"""Writes the pages of the training site (deploy/test/upstream): every path the legitimate sessions of the set
visit. The upstream answers 200 to those paths and 404 to every other one, like a real site; the list is read by
the upstream of the training stack (scripts/train-model.sh).

The path is the one model/replay.py sends, as the Go server sees it (net/http decodes the percent-escapes of the
request target once), so `%20` of a recorded URL is the space of the path here too.

  python3 model/upstream_paths.py --samples samples.jsonl --out upstream-paths.txt
"""

import argparse
import json
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from replay import MAX_PATH, path_of  # noqa: E402


def sent_path(url):
    """the path of the request as the upstream sees it: the target model/replay.py sends, without the query, with
    the percent-escapes decoded once (as main.go of the upstream reads r.RequestURI). urlsplit is not used: a path
    of a real site may begin with // (//index.php), and urlsplit takes the first segment for a host"""
    quoted = path_of(url or "/")[:MAX_PATH]
    path = quoted.split("?", 1)[0]
    return urllib.parse.unquote(path)


def paths_of(samples):
    """the paths of the legitimate requests of the set; "/" is always a page"""
    paths = {"/"}
    for sample in samples:
        if int(sample.get("label", 0)) != 0:
            continue
        path = sent_path(sample.get("url") or "/")
        if "\n" in path or "\r" in path:
            continue
        paths.add(path)
    return paths


def write_paths(samples, out):
    paths = paths_of(samples)
    with open(out, "w", encoding="utf-8") as f:
        for path in sorted(paths):
            f.write(path + "\n")
    return len(paths)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--samples", required=True, help="samples.jsonl of model/datasets.py")
    ap.add_argument("--out", required=True, help="the list of the paths (one per line)")
    args = ap.parse_args(argv)

    with open(args.samples, encoding="utf-8") as f:
        samples = (json.loads(line) for line in f)
        count = write_paths(samples, args.out)
    print(f"site paths: {count}", file=sys.stderr)


if __name__ == "__main__":
    main()
