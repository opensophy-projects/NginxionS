#!/usr/bin/env python3
"""Restores a branch of a GitHub repository from the API: the tree of the commit and the content of every file.
The branch may be deleted, but its commits and their files are still in the API (until the garbage collection).

  python3 scripts/restore-branch.py --repo opensophy-projects/NginxionS --ref d3a206bc321cc0e43c6be088bdada61b69f581a6 \
      --out /tmp/restored --only model scripts .github/workflows docs CODE_OF_CONDUCT.md
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path

API = "https://api.github.com"


def request(url, token):
    for attempt in range(5):
        proc = subprocess.run(
            ["curl", "-sS", "--fail-with-body", "-H", f"Authorization: Bearer {token}",
             "-H", "Accept: application/vnd.github+json", "-H", "User-Agent: restore-branch", url],
            capture_output=True, text=True)
        if proc.returncode == 0:
            return json.loads(proc.stdout)
        time.sleep(2 + attempt * 2)
    raise SystemExit(f"request failed: {url}\n{proc.stdout[:500]}\n{proc.stderr[:300]}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--ref", required=True, help="the commit or the branch")
    ap.add_argument("--out", required=True)
    ap.add_argument("--token", default=os.environ.get("GITHUB_TOKEN", ""))
    ap.add_argument("--only", nargs="*", default=None, help="the paths to restore (default: all)")
    ap.add_argument("--list", action="store_true", help="only print the tree")
    args = ap.parse_args(argv)

    commit = request(f"{API}/repos/{args.repo}/commits/{args.ref}", args.token)
    sha = commit["sha"]
    print(f"commit {sha}: {commit['commit']['message'].splitlines()[0]}")

    tree = request(f"{API}/repos/{args.repo}/git/trees/{sha}?recursive=1", args.token)
    entries = [e for e in tree.get("tree", []) if e["type"] == "blob"]
    if args.only:
        prefixes = tuple(args.only)
        entries = [e for e in entries if e["path"].startswith(prefixes)]
    print(f"files: {len(entries)}")

    if args.list:
        for e in entries:
            print(f"{e['size']:>9} {e['path']}")
        return

    out = Path(args.out)
    for e in entries:
        path = out / e["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            continue
        data = request(f"{API}/repos/{args.repo}/contents/{e['path']}?ref={sha}", args.token)
        if data.get("encoding") == "base64":
            path.write_bytes(base64.b64decode(data["content"]))
        elif data.get("content") is not None:
            path.write_bytes(data["content"].encode("utf-8"))
        else:
            print(f"  skipped (too big): {e['path']}", file=sys.stderr)
        print(f"  {e['path']}")

    print(f"\nrestored into {out}")


if __name__ == "__main__":
    main()
