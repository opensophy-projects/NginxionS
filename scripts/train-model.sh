#!/usr/bin/env bash
# Trains the WAF model of NginxionS on the real agent and decides whether it may be released (docs/MODEL.md):
#   1. brings up the production stack with the feature dump of the agent (deploy/test/compose.training.yaml) and sets
#      it up like an administrator: a site train.local, the default policy in prevent mode, sources identified by
#      X-Forwarded-For (model/replay.py sends the requests of a session from one source over one connection);
#   2. sends every request of $SAMPLES through it with the stock model: the agent writes what it found in each value,
#      model/replay.py what it decided; a session (a recorded site or one list of a fuzzer) goes whole, in order;
#   3. trains the new model on the training part (model/train.py);
#   4. installs it the way an administrator does (WAF -> Agent -> model upload; the agent restarts) and sends the
#      held-out part through it;
#   5. compares (model/evaluate.py): exit 1 when the new model may not be released.
#
#   NGINXIONS_REGISTRY=docker.io/opensophy NGINXIONS_VERSION=<tag> SAMPLES=samples.jsonl scripts/train-model.sh
#
# Results in $WORK (model-work): out/ (open-appsec-advanced-model.tgz, waap.data, model-card.json), metrics.json,
# report.md, the verdicts and the policy. PYTHON: a Python with model/requirements.txt.
set -euo pipefail

cd "$(dirname "$0")/.."
WORK="${WORK:-model-work}"
SAMPLES="${SAMPLES:?SAMPLES=<samples.jsonl of model/datasets.py>}"
PYTHON="${PYTHON:-python3}"
# the runner has 4 vCPU: more connections only queue at the agent, and the scan of every value waits
WORKERS="${WORKERS:-8}"
MODEL_NAME="${MODEL_NAME:-$(date -u +%F)}"
mkdir -p "$WORK"
work="$(cd "$WORK" && pwd)"
samples="$(cd "$(dirname "$SAMPLES")" && pwd)/$(basename "$SAMPLES")"
# the journal of the run: it goes to the artifact of the run, so that a failure can be read after the run
# (the journal of the run itself is not kept by the platform for that long)
exec > >(tee -a "$work/train.log") 2>&1
export NGINXIONS_FEATURES_DIR="$work/features"
rm -rf "$NGINXIONS_FEATURES_DIR" "$work/dump-stock" "$work/dump-new"
mkdir -p "$NGINXIONS_FEATURES_DIR" "$work/dump-stock"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-nginxions-train}"
bash deploy/broker/manage.sh prepare "$COMPOSE_PROJECT_NAME"
compose=(docker compose -f deploy/compose.yaml -f deploy/test/compose.training.yaml)
ADMIN="https://127.0.0.1:${NGINXIONS_ADMIN_PORT:-81}"
SITE="http://127.0.0.1:${NGINXIONS_HTTP_PORT:-80}"
JAR="$work/cookies"
rm -f "$JAR"

step() {
  echo "==> $*"
  # the runner is a 4 vCPU box: a phase that starves it of memory or disk loses the whole job (GitHub reports
  # "the hosted runner lost communication with the server"), so the state is written before every phase
  echo "    free: $(free -m | awk '/Mem:/{print $7}') MB, disk: $(df -Pm . | awk 'NR==2{print $4}') MB"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
api() {
  local out code
  out=$(curl -sS --max-time 60 -k -b "$JAR" -c "$JAR" -w '\n%{http_code}' -H 'Content-Type: application/json' "$@")
  code=$(printf '%s' "$out" | tail -n 1)
  case "$code" in
    2*) printf '%s' "$out" | sed '$d' ;;
    *) fail "$* -> $code: $(printf '%s' "$out" | sed '$d')" ;;
  esac
}
# the verdict of the site for a request from a source of its own: 200 passed, 403 blocked
probe() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H 'Host: train.local' -H "X-Forwarded-For: 10.9.9.$1" \
  -H 'X-Nginxions-Sample: probe' "$SITE$2" || true; }
XSS='/?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E'
# a round of 64 attacks over 16 connections at once (every nginx worker gets some): how many were not blocked
missed() {
  seq 1 64 | xargs -P 16 -I{} curl -s -o /dev/null -w '%{http_code}\n' --max-time 10 -H 'Host: train.local' \
    -H 'X-Forwarded-For: 10.9.8.{}' -H 'X-Nginxions-Sample: probe' "$SITE$XSS" | grep -vc '^403$' || true
}
# the WAF decides, and in every nginx worker: after a start of the agent the workers attach one by one, and one
# that has not yet lets requests through uninspected (fail-open)
wait_verdicts() {
  for i in $(seq 1 90); do
    ok=$(probe 1 '/?q=hello')
    blocked=$(probe 2 "$XSS")
    [ "$ok" = 200 ] && [ "$blocked" = 403 ] && break
    [ "$i" = 90 ] && fail "the WAF does not decide: a normal request -> $ok, XSS -> $blocked"
    sleep 2
  done
  clean=0
  for i in $(seq 1 60); do
    m=$(missed)
    if [ "$m" = 0 ]; then clean=$((clean + 1)); else clean=0; fi
    [ "$clean" = 3 ] && return 0
    [ "$i" = 60 ] && fail "the WAF lets attacks through: $m of 64 in the last round"
    sleep 5
  done
}

cleanup() {
  status=$?
  if [ $status -ne 0 ]; then
    echo "--- logs (failure) ---"
    "${compose[@]}" logs --no-color --tail 80 openappsec nginxions || true
  fi
  [ "${KEEP:-}" = 1 ] || "${compose[@]}" down -v --remove-orphans > /dev/null 2>&1 || true
  exit $status
}
trap cleanup EXIT

step "the pages of the test site: the paths of the legitimate sessions of the set (every other path is 404)"
"$PYTHON" model/upstream_paths.py --samples "$samples" --out "$work/upstream-paths.txt"

step "the stack (without CrowdSec: it would ban the runner for the attacks of the set)"
# NginxionS: test volume mount before starting containers
touch "$NGINXIONS_FEATURES_DIR/test-mount-$$.txt" || fail "feature dump directory is not writable: $NGINXIONS_FEATURES_DIR"
rm -f "$NGINXIONS_FEATURES_DIR/test-mount-$$.txt"
# NginxionS: ensure directory has correct permissions for agent process
chmod 777 "$NGINXIONS_FEATURES_DIR" || fail "cannot chmod feature dump directory: $NGINXIONS_FEATURES_DIR"
"${compose[@]}" up -d --no-build nginxions openappsec test-upstream
for i in $(seq 1 90); do
  state=$(docker inspect -f '{{.State.Health.Status}}' "$("${compose[@]}" ps -q nginxions)" 2> /dev/null || true)
  [ "$state" = healthy ] && break
  [ "$i" = 90 ] && fail "nginxions is not healthy: $state"
  sleep 2
done

step "set up: admin, site train.local, default policy prevent, sources by X-Forwarded-For"
for i in $(seq 1 60); do
  curl -sk --max-time 5 "$ADMIN/api/" | grep -q '"status": *"OK"' && break
  [ "$i" = 60 ] && fail "admin API did not become ready"
  sleep 2
done
password="nginxions-train-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
api "$ADMIN/api/users" -d "{\"name\": \"Admin\", \"nickname\": \"admin\", \"email\": \"admin@nginxions.test\",
  \"auth\": {\"type\": \"password\", \"secret\": \"$password\"}}" > /dev/null
api "$ADMIN/api/tokens" -d "{\"identity\": \"admin@nginxions.test\", \"secret\": \"$password\"}" > /dev/null
# no exploit filter of nginx: only the model decides
api "$ADMIN/api/nginx/proxy-hosts" -d '{"domain_names": ["train.local"], "forward_scheme": "http",
  "forward_host": "test-upstream", "forward_port": "80", "block_exploits": false}' > /dev/null
xff=$(api "$ADMIN/api/nginxions/waf/policy/objects" -d '{"kind": "source_identifiers", "name": "train-xff",
  "spec": {"sourcesIdentifiers": [{"identifier": "headerkey", "value": ["x-forwarded-for"]}]}}' | jq -r .id)
# prevent, not prevent-learn: learning would change the verdicts while the set is sent
policy=$(api "$ADMIN/api/nginxions/waf/policy/objects" | jq -c --argjson xff "$xff" \
  '(.policy // {}) + {mode: "prevent", sourceIdentifiers: $xff} | with_entries(select(.value != null))')
api -X PUT "$ADMIN/api/nginxions/waf/policy/default" -d "$policy" > /dev/null
api -X POST "$ADMIN/api/nginxions/waf/policy/apply" > /dev/null
wait_verdicts
api "$ADMIN/api/nginxions/waf/policy" > "$work/policy.json"
docker cp "$("${compose[@]}" ps -q openappsec):/etc/cp/conf/waap/waap.data" "$work/waap-stock.data"
grep -q '"waap_scores"' "$work/waap-stock.data" || fail "no stock model in the agent"

step "the stock model: the held-out part (the baseline of the gate: the same sessions as the new model)"
# NginxionS: the gate compares the requests the new model sees with what the model of the image does on the same
# requests, sent the same way (whole sessions, from one source each, in order). The sources are salted: the run
# that follows (the whole set, for training) must not meet the behavior and the reputation of this one.
"$PYTHON" model/replay.py --samples "$samples" --split test --workers "$WORKERS" --target "$SITE" \
  --salt baseline --out "$work/verdicts-stock-test.jsonl"

step "the stock model: every request of the set"
# NginxionS: verify volume is mounted in the container
docker_check_mount=$(docker exec "$("${compose[@]}" ps -q openappsec)" test -d /var/log/nginxions-features && echo "mounted" || echo "NOT_MOUNTED")
if [ "$docker_check_mount" != "mounted" ]; then
  fail "feature dump directory not mounted in openappsec container (/var/log/nginxions-features)"
fi
# Check if directory is writable by the agent process
docker exec "$("${compose[@]}" ps -q openappsec)" touch /var/log/nginxions-features/docker-write-test 2>/dev/null && \
  docker exec "$("${compose[@]}" ps -q openappsec)" rm /var/log/nginxions-features/docker-write-test 2>/dev/null || \
  fail "openappsec container cannot write to /var/log/nginxions-features (permissions issue)"
"$PYTHON" model/replay.py --samples "$samples" --workers "$WORKERS" --target "$SITE" --out "$work/verdicts-stock.jsonl"
sleep 2
# NginxionS: check if feature dump directory is accessible and mounted
if [ ! -d "$NGINXIONS_FEATURES_DIR" ]; then
  fail "feature dump directory not found: $NGINXIONS_FEATURES_DIR (the volume may not be mounted)"
fi
ls -la "$NGINXIONS_FEATURES_DIR" >&2 || fail "cannot list feature dump directory"
# NginxionS: collect feature dump files (may be from multiple pids if agent restarted)
openappsec_id="$("${compose[@]}" ps -q openappsec)"
find "$NGINXIONS_FEATURES_DIR" -maxdepth 1 -name "*.jsonl" -type f -exec mv {} "$work/dump-stock/" \; 2>/dev/null || \
  fail "the agent wrote no features (check: docker exec $openappsec_id ls -la /var/log/nginxions-features)"
[ -n "$(find "$work/dump-stock" -name "*.jsonl" -type f -print -quit)" ] || fail "no feature files found in $work/dump-stock"
echo "    dump-stock: $(du -sh "$work/dump-stock" | cut -f1) ($(cat "$work"/dump-stock/*.jsonl | wc -l) rows)"

step "training"
# NginxionS: the trainer holds the whole feature dump in memory, and the hosted runner has 16 GB: the stack is
# stopped while it runs (nothing of it is needed until the new model is installed), so that the kernel does not
# kill the runner instead. It is started again for the install of the model.
"${compose[@]}" stop nginxions openappsec test-upstream > /dev/null 2>&1 || true
"$PYTHON" model/train.py --samples "$samples" --dump "$work/dump-stock" --verdicts "$work/verdicts-stock.jsonl" \
  --base "$work/waap-stock.data" --name "$MODEL_NAME" --out "$work/out" --l2 "${L2:-0.2}" \
  --max-fpr "${MAX_FPR:-0.03}" --fp-cost "${FP_COST:-6.0}"
"${compose[@]}" start nginxions openappsec test-upstream > /dev/null 2>&1 || true
# the containers were stopped for the training: the upload below needs the admin API of nginxions again
for i in $(seq 1 60); do
  curl -sk --max-time 5 "$ADMIN/api/" | grep -q '"status": *"OK"' && break
  [ "$i" = 60 ] && fail "the admin API did not come back after the training"
  sleep 2
done

step "install the new model like an administrator (WAF -> Agent -> model), the agent restarts"
# the stack was stopped for the training and comes back here: even when the admin API answers, the agent may
# still be restarting and drop the connection in the middle of the upload (curl exit 35, "Broken pipe"), so the
# upload is retried instead of failing a run that took an hour
for i in $(seq 1 5); do
  if curl -sS --fail-with-body --max-time 300 -k -b "$JAR" -X PUT -H 'Content-Type: application/octet-stream' \
    --data-binary "@$work/out/open-appsec-advanced-model.tgz" "$ADMIN/api/nginxions/waf/agent/model?apply=true" > /dev/null; then
    break
  fi
  [ "$i" = 5 ] && fail "the model upload failed 5 times"
  echo "    the upload was dropped by the agent, retrying in 10 s ($i/5)" >&2
  sleep 10
done
for i in $(seq 1 90); do
  docker exec "$("${compose[@]}" ps -q openappsec)" head -c 200 /etc/cp/conf/waap/waap.data 2> /dev/null \
    | grep -qF "NginxionS $MODEL_NAME" && break
  [ "$i" = 90 ] && fail "the agent did not take the new model"
  sleep 2
done
wait_verdicts
# the rows of the probes stay (sample "probe", not in the set): the agent keeps its files open, a file removed
# now would take everything it writes after

step "the new model: the held-out part"
# NginxionS: a salt of its own, so the sessions start cold: the behavior and the reputation the run of the whole
# set left on the unsalted sources must not make the first request of a session look like the middle of it
"$PYTHON" model/replay.py --samples "$samples" --split test --workers "$WORKERS" --target "$SITE" \
  --salt candidate --out "$work/verdicts-new.jsonl"
sleep 2
mkdir -p "$work/dump-new"
# NginxionS: check if feature dump directory is accessible
ls -la "$NGINXIONS_FEATURES_DIR" >&2 || fail "cannot list feature dump directory after model installation"
# NginxionS: collect feature dump files (may be from multiple pids if agent restarted)
find "$NGINXIONS_FEATURES_DIR" -maxdepth 1 -name "*.jsonl" -type f -exec mv {} "$work/dump-new/" \; 2>/dev/null || \
  fail "the agent wrote no features with the new model (check: docker exec $openappsec_id ls -la /var/log/nginxions-features)"
[ -n "$(find "$work/dump-new" -name "*.jsonl" -type f -print -quit)" ] || fail "no feature files found in $work/dump-new after model update"
echo "    dump-new: $(du -sh "$work/dump-new" | cut -f1) ($(cat "$work"/dump-new/*.jsonl | wc -l) rows)"

step "comparison and the release gate"
"$PYTHON" model/evaluate.py --samples "$samples" --stock "$work/verdicts-stock-test.jsonl" \
  --candidate "$work/verdicts-new.jsonl" --dump "$work/dump-new" --stock-dump "$work/dump-stock" --model "$work/out/waap.data" \
  --card "$work/out/model-card.json" --summary "$work/report.md" --out "$work/metrics.json" \
  --requests "$work/requests.jsonl" \
  --max-tnr-drop "${MAX_TNR_DROP:-0.02}" --max-tpr-drop "${MAX_TPR_DROP:-0.005}" \
  --target-tnr "${TARGET_TNR:-0.97}" --target-tpr "${TARGET_TPR:-0.70}" --max-fpr "${MAX_FPR:-0.03}"

# NginxionS: the load of the stack with the model that is being released (model/perf.py, docs/MODEL.md). The
# held-out part goes through the stack once more, from sources of its own (the salt gives the run cold clients),
# while docker stats samples the containers: the report of the run says what one request costs and how much the
# stack does in a second on the hardware of the runner. The phase comes after the gate on purpose: a failure of
# it must not hide the decision about the model, and a missing load must not cancel a run that passed.
step "the load of the stack with the new model"
openappsec_id=$("${compose[@]}" ps -q openappsec)
nginxions_id=$("${compose[@]}" ps -q nginxions)
: > "$work/docker-stats.tsv"
"$PYTHON" model/replay.py --samples "$samples" --split test --workers "$WORKERS" --target "$SITE" \
  --salt perf --timings "$work/timings-perf.jsonl" --out "$work/verdicts-perf.jsonl" &
replay_pid=$!
while kill -0 "$replay_pid" 2> /dev/null; do
  # the CPU and the memory of the containers of the stack, the same second of the run: the peak of the load
  docker stats --no-stream --format '{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}' \
    "$openappsec_id" "$nginxions_id" >> "$work/docker-stats.tsv" 2> /dev/null || true
  sleep 1
done
wait "$replay_pid" || echo "    the replay of the load failed (the report of the load is missing)"
if "$PYTHON" model/perf.py --timings "$work/timings-perf.jsonl" --stats "$work/docker-stats.tsv" \
  --workers "$WORKERS" --hardware "${RUNNER_OS:-Linux} ${RUNNER_ARCH:-X64}, 4 vCPU, 16 GB" \
  --out "$work/perf.json" --markdown "$work/perf.md"; then
  cat "$work/perf.md" >> "$work/report.md"
else
  echo "    model/perf.py failed (the report of the load is missing)"
fi
