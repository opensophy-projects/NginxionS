"""Reproduce the I0 source audit without merging or executing upstream code."""
import argparse
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ROOT / "deploy/openappsec/sources.env"
BASE = {"openappsec": ("agent", "OPENAPPSEC"), "attachment": ("attachment", "ATTACHMENT"),
        "smartsync": ("smartsync", "SMARTSYNC"), "smartsync-tuning": ("smartsync-tuning", "TUNING"),
        "smartsync-shared-files": ("smartsync-shared-files", "SHARED_FILES")}
I0 = {"openappsec": "c737e255c5f0c520cee99ab6b6df51c5f4e355a2",
      "attachment": "4c88f6389e301fd1958b0448f0e0ce01888a20c5"}


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args]).decode().strip()


def tree(repo, ref):
    rows = git(repo, "ls-tree", "-r", "-z", ref)
    return {path: meta for row in rows.split("\0") if row for meta, path in [row.split("\t", 1)]}


def delta(a, b):
    return {"missing": sorted(a.keys() - b.keys()), "added": sorted(b.keys() - a.keys()),
            "changed": sorted(k for k in a.keys() & b.keys() if a[k] != b[k])}


def snapshot(dest, project, commit, export):
    repo = dest / project
    repo.mkdir(exist_ok=True)
    if not (repo / ".git").exists():
        git(repo, "init", "-q")
    if subprocess.run(["git", "-C", repo, "cat-file", "-e", commit + "^{commit}"],
                      stderr=subprocess.DEVNULL).returncode:
        url = f"https://github.com/openappsec/{project}.git"
        git(repo, "fetch", "--no-tags", "--depth=1", url, commit)
    if git(repo, "rev-parse", commit + "^{commit}") != commit:
        raise ValueError(commit)
    git(repo, "update-ref", "refs/i0/" + commit, commit)
    if export:
        git(repo, "archive", "--format=tar.gz", "-o", str(dest / f"{project}-{commit}.tar.gz"), commit)
    return tree(repo, commit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path, help="directory outside the source tree")
    parser.add_argument("--archives", action="store_true", help="export the full original trees including licences")
    parser.add_argument("--staged", action="store_true", help="compare the Git index instead of HEAD")
    parser.add_argument("--reference-attachment", action="store_true", help="only export the I0 attachment archive")
    args = parser.parse_args()
    dest = args.cache.resolve()
    if dest.is_relative_to(ROOT):
        parser.error("keep reference copies outside the build contexts")
    dest.mkdir(parents=True, exist_ok=True)
    if args.reference_attachment:
        snapshot(dest, "attachment", I0["attachment"], True)
        print(dest / f"attachment-{I0['attachment']}.tar.gz")
        return
    refs = dict(re.findall(r"^(\w+)_REF=([a-f0-9]{40})$", SOURCES.read_text(), re.M))
    fork = git(ROOT, "write-tree") if args.staged else git(ROOT, "rev-parse", "HEAD")
    report = {"fork": fork, "projects": {}}
    for project, (folder, key) in BASE.items():
        ref = refs[key]
        src = snapshot(dest, project, ref, args.archives)
        local = tree(ROOT, f"{fork}:openappsec/{folder}")
        result = {"source": ref, "source_to_fork": delta(src, local)}
        if project in I0:
            baseline = snapshot(dest, project, I0[project], args.archives)
            result.update(i0=I0[project], source_to_i0=delta(src, baseline), i0_to_fork=delta(baseline, local))
        report["projects"][project] = result
        print(project, {k: len(v) for k, v in result["source_to_fork"].items()})
    (dest / "comparison.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
