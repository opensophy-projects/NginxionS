#!/usr/bin/env bash
# Prepares the data of the training of the WAF model (docs/MODEL.md) in $WORK:
#   samples.jsonl       the labelled set: the legitimate traffic of the WAF Comparison Project, its attacks,
#                       the false positives of mgm-web-attack-payloads and our own cases (model/cases)
#   The split into train and test is by group (a site, a payload, a case file), never by request.
#
#   WCP_DATA=https://downloads.openappsec.io/waf-comparison-project bash scripts/prepare-training-data.sh
#   LEGIT_FRACTION=0.15 bash scripts/prepare-training-data.sh
set -euo pipefail

cd "$(dirname "$0")/.."
WORK="${WORK:-model-work}"
LEGIT_FRACTION="${LEGIT_FRACTION:-0.15}"
WCP_DATA="${WCP_DATA:-https://downloads.openappsec.io/waf-comparison-project}"
PYTHON="${PYTHON:-python3}"
MG_REF="${MG_REF:-main}"

mkdir -p "$WORK/data"
data="$(cd "$WORK/data" && pwd)"

step() { printf '==> %s\n' "$*"; }

step "the sets of the WAF Comparison Project"
for f in legitimate malicious; do
	if [ ! -s "$data/$f.zip" ]; then
		curl -sSfL --retry 5 --retry-all-errors -o "$data/$f.zip" "$WCP_DATA/$f.zip"
	fi
done

step "the false positives of mgm-web-attack-payloads"
if [ ! -d "$data/mgm" ]; then
	rm -rf "$data/mgm"
	git archive --remote="https://github.com/openappsec/mgm-web-attack-payloads.git" "$MG_REF" nuclei/payloads 2>/dev/null \
		| tar -x -C "$data" || {
		# the git server may not allow the archive protocol: clone it shallow
		rm -rf "$data/mgm-clone"
		git clone --quiet --depth 1 https://github.com/openappsec/mgm-web-attack-payloads.git "$data/mgm-clone"
		mkdir -p "$data/mgm"
		cp -r "$data/mgm-clone/nuclei/payloads/." "$data/mgm/"
		rm -rf "$data/mgm-clone"
	}
fi

step "the labelled set"
"$PYTHON" model/datasets.py \
	--legit "$data/legitimate.zip" --legit-fraction "$LEGIT_FRACTION" \
	--malicious "$data/malicious.zip" \
	--mgm "$data/mgm" \
	--registry "${REGISTRY:-$PWD/training/payload-registry}" \
	--cases model/cases \
	--out "$WORK/samples.jsonl"

# the legitimate set is 1.2 GB and is not needed any more
rm -f "$data/legitimate.zip"

step "the summary of the set"
"$PYTHON" - "$WORK/samples.jsonl" <<'PY'
import collections, json, sys
counts = collections.Counter()
groups = collections.defaultdict(set)
with open(sys.argv[1], encoding="utf-8") as f:
    for line in f:
        s = json.loads(line)
        counts[(s["source"], s["split"], s["label"])] += 1
        groups[(s["source"], s["category"])].add(s["split"])
for key in sorted(counts):
    print(f"{key[0]:14} {key[1]:5} label={key[2]} {counts[key]:7}")
print(f"total {sum(counts.values())}")
PY
