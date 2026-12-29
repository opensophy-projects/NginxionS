#!/bin/sh
# Privileged end-to-end test for nginxions-edge forwarding policy: zones, default drop, transactional
# apply/confirm/rollback, ban propagation to the forward chain and ban re-sync after table recreation.
# Must run as root in an isolated network namespace (the Docker wrapper scripts/test-edge-privileged.sh does this).
set -eu

BIN="${1:?usage: forward-integration.sh /path/to/nginxions-edge}"
WORK="${EDGE_PRIVILEGED_WORK:-/tmp/nginxions-edge-privileged}"
SOCK="$WORK/edge.sock"
API="http://localhost"
rm -rf "$WORK"
mkdir -p "$WORK/state"

cleanup() {
	[ -n "${EDGE_PID:-}" ] && kill "$EDGE_PID" 2>/dev/null || true
	ip netns del cli 2>/dev/null || true
	ip netns del srv 2>/dev/null || true
	ip link del cli0 2>/dev/null || true
	ip link del srv0 2>/dev/null || true
}
trap cleanup EXIT INT TERM

api() {
	method="$1"; path="$2"; body="${3:-}"
	if [ -n "$body" ]; then
		curl -fsS --unix-socket "$SOCK" -X "$method" -H 'Content-Type: application/json' -d "$body" "$API$path"
	else
		curl -fsS --unix-socket "$SOCK" -X "$method" "$API$path"
	fi
}

# Fail loudly with the API response when a request is expected to be rejected/succeed.
expect_status() {
	want="$1"; method="$2"; path="$3"; body="${4:-}"
	if [ -n "$body" ]; then
		code=$(curl -sS -o "$WORK/resp.json" -w '%{http_code}' --unix-socket "$SOCK" -X "$method" -H 'Content-Type: application/json' -d "$body" "$API$path")
	else
		code=$(curl -sS -o "$WORK/resp.json" -w '%{http_code}' --unix-socket "$SOCK" -X "$method" "$API$path")
	fi
	if [ "$code" != "$want" ]; then
		echo "FAIL: $method $path -> HTTP $code, want $want: $(cat "$WORK/resp.json")" >&2
		exit 1
	fi
}

# open_port PORT: TCP connect from cli netns must succeed.
open_port() {
	ip netns exec cli nc -w 2 10.0.1.2 "$1" </dev/null >/dev/null 2>&1
}

# closed_port PORT: TCP connect from cli netns must be blocked/timed out.
closed_port() {
	if ip netns exec cli nc -w 1 10.0.1.2 "$1" </dev/null >/dev/null 2>&1; then
		return 1
	fi
	return 0
}

expect_open() {
	if ! open_port "$1"; then echo "FAIL: expected port $1 to be reachable ($2)" >&2; exit 1; fi
}
expect_closed() {
	if ! closed_port "$1"; then echo "FAIL: expected port $1 to be blocked ($2)" >&2; exit 1; fi
}

# A foreign (non-nginxions) table must survive every edge apply/rollback untouched.
nft add table inet foreign_guard
nft add chain inet foreign_guard input '{ type filter hook input priority 10; policy accept; }'
nft add rule inet foreign_guard input counter

# --- topology: cli (10.0.0.2) -> edge host -> srv (10.0.1.2) ------------------------------------------------------
ip netns add cli
ip netns add srv
ip link add cli0 type veth peer name cli1
ip link set cli1 netns cli
ip link add srv0 type veth peer name srv1
ip link set srv1 netns srv
ip addr add 10.0.0.1/24 dev cli0
ip link set cli0 up
ip addr add 10.0.1.1/24 dev srv0
ip link set srv0 up
ip netns exec cli sh -ec 'ip link set lo up; ip addr add 10.0.0.2/24 dev cli1; ip link set cli1 up; ip route add 10.0.1.0/24 via 10.0.0.1'
ip netns exec srv sh -ec 'ip link set lo up; ip addr add 10.0.1.2/24 dev srv1; ip link set srv1 up; ip route add 10.0.0.0/24 via 10.0.1.1'
sysctl -qw net.ipv4.ip_forward=1
ip netns exec srv sh -c 'while true; do nc -l -p 8080 >/dev/null 2>&1 || true; done' &
ip netns exec srv sh -c 'while true; do nc -l -p 9090 >/dev/null 2>&1 || true; done' &
sleep 0.3

cat > "$WORK/modules.json" <<'EOF'
{"version":1,"profile":"edge","packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":1000000,"maxNewConnectionsPerSec":1000000,"portScanThreshold":1000,"banDurationMinutes":10}}}}
EOF
cat > "$WORK/network.json" <<'EOF'
{"mode":"prevent","defaultAction":"drop","zones":{"lan":{"interfaces":["cli0"]},"dmz":{"interfaces":["srv0"]}},"rules":[{"name":"allow-8080","from":"lan","to":"dmz","protocol":"tcp","ports":["8080"],"action":"accept"}]}
EOF

# Baseline: forwarding works with no edge rules.
expect_open 8080 "baseline"
expect_open 9090 "baseline"

"$BIN" --config "$WORK/modules.json" --network-config "$WORK/network.json" --state-dir "$WORK/state" --socket "$SOCK" --confirm-window 60s >"$WORK/edge.log" 2>&1 &
EDGE_PID=$!
for _ in $(seq 1 50); do
	if curl -fsS --unix-socket "$SOCK" "$API/healthz" >/dev/null 2>&1; then break; fi
	sleep 0.1
done
api GET /healthz >/dev/null

# --- apply -> pending, enforce, rollback-pending, apply -> confirm ------------------------------------------------
expect_status 202 POST /apply
expect_open 8080 "pending policy"
expect_closed 9090 "pending policy default drop"
expect_status 200 POST /rollback-pending
expect_open 9090 "after rollback-pending"

expect_status 202 POST /apply
expect_status 200 POST /confirm
expect_open 8080 "confirmed policy"
expect_closed 9090 "confirmed policy default drop"

# --- manual ban reaches the forward chain, delete unblocks --------------------------------------------------------
expect_status 201 POST /bans '{"ip":"10.0.0.2","ttlSeconds":30,"reason":"integration"}'
expect_closed 8080 "manual ban"
expect_status 200 DELETE /bans/10.0.0.2
expect_open 8080 "after unban"

# --- table recreation on a new revision keeps active bans ---------------------------------------------------------
expect_status 201 POST /bans '{"ip":"10.0.0.2","ttlSeconds":30,"reason":"integration"}'
cat > "$WORK/network.json" <<'EOF'
{"mode":"prevent","defaultAction":"drop","zones":{"lan":{"interfaces":["cli0"]},"dmz":{"interfaces":["srv0"]}},"rules":[{"name":"allow-8080","from":"lan","to":"dmz","protocol":"tcp","ports":["8080","8081"],"action":"accept"}]}
EOF
expect_status 202 POST /apply
expect_status 200 POST /confirm
expect_closed 8080 "ban survives table recreation"
expect_status 200 DELETE /bans/10.0.0.2
expect_open 8080 "unban after recreation"
expect_closed 9090 "second revision default drop"

# --- rollback restores the previous revision, second rollback clears all managed tables ----------------------------
expect_status 200 POST /rollback
expect_open 8080 "rollback to first revision"
expect_closed 9090 "rollback to first revision default drop"
expect_status 200 POST /rollback
expect_open 9090 "cleared ruleset"
expect_open 8080 "cleared ruleset"

# No nginxions tables may remain after the explicit rollback to no history.
if nft list tables | grep -q nginxions; then
	echo "FAIL: managed nftables tables remain after rollback with no history:" >&2
	nft list tables >&2
	exit 1
fi

# --- NAT: destination port-forward and source masquerade in prevent mode ------------------------------------------
dnat_probe() {
	ip netns exec cli nc -w 2 10.0.0.1 8443 </dev/null >/dev/null 2>&1
}
if dnat_probe; then echo "FAIL: DNAT target reachable before NAT policy" >&2; exit 1; fi

cat > "$WORK/network.json" <<'EOF'
{"mode":"prevent","defaultAction":"drop","zones":{"lan":{"interfaces":["cli0"]},"dmz":{"interfaces":["srv0"]}},"rules":[{"name":"allow-8080","from":"lan","to":"dmz","protocol":"tcp","ports":["8080"],"action":"accept"}],"nat":{"masquerade":[{"from":"lan","to":"dmz","source":"10.0.0.0/24"}],"portForwards":[{"name":"web","from":"lan","to":"dmz","protocol":"tcp","ports":["8443"],"destIp":"10.0.1.2","destPort":"8080"}]}}
EOF
expect_status 202 POST /apply
expect_status 200 POST /confirm
if ! dnat_probe; then echo "FAIL: port-forward 10.0.0.1:8443 -> 10.0.1.2:8080 did not work" >&2; exit 1; fi

ip netns exec srv tcpdump -i srv1 -n -l -c 1 'tcp[tcpflags] & tcp-syn != 0 and dst port 8080' >"$WORK/tcpdump.txt" 2>/dev/null &
TPID=$!
sleep 0.5
expect_open 8080 "direct connection under NAT"
sleep 0.3
kill "$TPID" 2>/dev/null || true
if ! grep -q '10\.0\.1\.1\..* > 10\.0\.1\.2\.8080' "$WORK/tcpdump.txt"; then
	echo "FAIL: masquerade did not translate source to 10.0.1.1: $(cat "$WORK/tcpdump.txt")" >&2
	exit 1
fi

if ! nft list table inet foreign_guard | grep -q 'counter packets'; then
	echo "FAIL: foreign nftables table was altered by edge apply/rollback" >&2
	nft list table inet foreign_guard >&2
	exit 1
fi

# --- capture -> L4 detector -> ban -> forward drop end-to-end -------------------------------------------------------
kill "$EDGE_PID" 2>/dev/null || true
wait "$EDGE_PID" 2>/dev/null || true
unset EDGE_PID
cat > "$WORK/modules.json" <<'EOF'
{"version":1,"profile":"edge","packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":1000000,"maxNewConnectionsPerSec":1000000,"portScanThreshold":4,"banDurationMinutes":10}}}}
EOF
cat > "$WORK/network.json" <<'EOF'
{"mode":"prevent","defaultAction":"drop","zones":{"lan":{"interfaces":["cli0"]},"dmz":{"interfaces":["srv0"]}},"rules":[{"name":"allow-8080","from":"lan","to":"dmz","protocol":"tcp","ports":["8080"],"action":"accept"}]}
EOF
"$BIN" --config "$WORK/modules.json" --network-config "$WORK/network.json" --state-dir "$WORK/state" --socket "$SOCK" --confirm-window 60s --capture-interfaces cli0 >"$WORK/edge-capture.log" 2>&1 &
EDGE_PID=$!
for _ in $(seq 1 50); do
	if curl -fsS --unix-socket "$SOCK" "$API/healthz" >/dev/null 2>&1; then break; fi
	sleep 0.1
done
api GET /healthz >/dev/null
expect_status 202 POST /apply
expect_status 200 POST /confirm
expect_open 8080 "before captured scan"
for p in 9001 9002 9003; do
	ip netns exec cli nc -w 1 10.0.1.2 "$p" </dev/null >/dev/null 2>&1 || true
done
banned=0
for _ in $(seq 1 30); do
	if api GET /bans | grep -q '"10.0.0.2"'; then banned=1; break; fi
	sleep 0.1
done
if [ "$banned" != 1 ]; then
	echo "FAIL: captured port scan did not create a ban:" >&2
	cat "$WORK/edge-capture.log" >&2
	exit 1
fi
expect_closed 8080 "after captured port-scan ban"
expect_status 200 DELETE /bans/10.0.0.2
expect_open 8080 "after unban of captured port scan"

# --- Suricata IDS/IPS: passive alert -> ban, then inline NFQUEUE drop ----------------------------------------------
kill "$EDGE_PID" 2>/dev/null || true
wait "$EDGE_PID" 2>/dev/null || true
unset EDGE_PID
mkdir -p "$WORK/ids-rules"
cat > "$WORK/ids-rules/nginxions-test.rules" <<'EOF'
alert tcp any any -> any 8080 (msg:"NginxionS IDS malicious test"; content:"NGINXIONS_MALICIOUS"; sid:9000100; rev:1; priority:1;)
drop tcp any any -> any 9090 (msg:"NginxionS IDS inline drop test"; flags:S; sid:9000101; rev:1; priority:3;)
EOF
cat > "$WORK/modules.json" <<'EOF'
{"version":1,"profile":"edge","packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":1000000,"maxNewConnectionsPerSec":1000000,"portScanThreshold":1000,"banDurationMinutes":5}},"ids-ips":{"mode":"prevent","settings":{"inline":false,"ruleSet":"et-open"}}}}
EOF
cat > "$WORK/network.json" <<'EOF'
{"mode":"prevent","defaultAction":"drop","zones":{"lan":{"interfaces":["cli0"]},"dmz":{"interfaces":["srv0"]}},"rules":[{"name":"allow-web","from":"lan","to":"dmz","protocol":"tcp","ports":["8080","9090"],"action":"accept"}]}
EOF
"$BIN" --config "$WORK/modules.json" --network-config "$WORK/network.json" --state-dir "$WORK/state" --socket "$SOCK" --confirm-window 60s \
	--suricata-bin suricata --ids-work-dir "$WORK/ids" --ids-rules-dir "$WORK/ids-rules" >"$WORK/edge-ids.log" 2>&1 &
EDGE_PID=$!
for _ in $(seq 1 50); do
	if curl -fsS --unix-socket "$SOCK" "$API/healthz" >/dev/null 2>&1; then break; fi
	sleep 0.1
done
api GET /healthz >/dev/null
expect_status 202 POST /apply
expect_status 200 POST /confirm
for _ in $(seq 1 80); do
	if grep -qsi "engine started" "$WORK/ids/suricata.log" "$WORK/edge-ids.log" 2>/dev/null; then break; fi
	sleep 0.25
done
if ! grep -qsi "engine started" "$WORK/ids/suricata.log" "$WORK/edge-ids.log" 2>/dev/null; then
	echo "FAIL: passive Suricata did not start:" >&2
	cat "$WORK/edge-ids.log" >&2
	[ -f "$WORK/ids/suricata.log" ] && cat "$WORK/ids/suricata.log" >&2
	exit 1
fi
expect_open 9090 "passive IDS must not drop traffic"
# Repeat the attack: AF_PACKET capture may miss the first flow while Suricata workers finish starting up.
banned=0
for _attempt in $(seq 1 8); do
	ip netns exec cli curl -s -o /dev/null --max-time 2 -X POST --data 'NGINXIONS_MALICIOUS' http://10.0.1.2:8080/ >/dev/null 2>&1 || true
	for _ in $(seq 1 25); do
		if api GET /bans | grep -q '"10.0.0.2"'; then banned=1; break; fi
		sleep 0.1
	done
	[ "$banned" = 1 ] && break
done
if [ "$banned" != 1 ]; then
	echo "FAIL: Suricata alert did not create a ban:" >&2
	cat "$WORK/edge-ids.log" >&2
	[ -f "$WORK/ids/eve.json" ] && cat "$WORK/ids/eve.json" >&2
	exit 1
fi
if ! api GET /bans | grep -q 'IDS/ids:NginxionS IDS malicious test'; then
	echo "FAIL: ban reason does not reference the Suricata signature:" >&2
	api GET /bans >&2
	exit 1
fi
expect_closed 8080 "after Suricata alert ban"
expect_status 200 DELETE /bans/10.0.0.2
expect_open 8080 "after unban of Suricata alert"

# Inline NFQUEUE mode: reconfigure the SAME daemon through apply (no edge restart): ids-ips inline=true must switch
# Suricata from passive to NFQUEUE, install the queue table and the low-severity drop rule must block SYN to 9090
# in the kernel queue while benign traffic to 8080 keeps working and no auto-ban is created.
: > "$WORK/ids/suricata.log" 2>/dev/null || true
cat > "$WORK/modules.json" <<'EOF'
{"version":1,"profile":"edge","packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":1000000,"maxNewConnectionsPerSec":1000000,"portScanThreshold":1000,"banDurationMinutes":5}},"ids-ips":{"mode":"prevent","settings":{"inline":true,"ruleSet":"et-open"}}}}
EOF
expect_status 202 POST /apply
expect_status 200 POST /confirm
if ! nft list table inet nginxions_ids 2>/dev/null | grep -q "queue flags bypass to 4"; then
	echo "FAIL: inline nftables queue table is missing:" >&2
	nft list tables >&2
	exit 1
fi
for _ in $(seq 1 80); do
	if grep -qsi "engine started" "$WORK/ids/suricata.log" 2>/dev/null; then break; fi
	sleep 0.25
done
if ! grep -qsi "engine started" "$WORK/ids/suricata.log" 2>/dev/null; then
	echo "FAIL: inline Suricata did not start after runtime reconfiguration:" >&2
	cat "$WORK/edge-ids.log" >&2
	[ -f "$WORK/ids/suricata.log" ] && cat "$WORK/ids/suricata.log" >&2
	exit 1
fi
if ! grep -q "starting Suricata in inline NFQUEUE" "$WORK/edge-ids.log"; then
	echo "FAIL: edge did not log analyzer reconfiguration to inline mode:" >&2
	cat "$WORK/edge-ids.log" >&2
	exit 1
fi
expect_open 8080 "inline mode benign traffic"
expect_closed 9090 "inline drop rule"
expect_open 8080 "benign traffic after inline drop"
if api GET /bans | grep -q '"10.0.0.2"'; then
	echo "FAIL: low-severity inline drop must not auto-ban the source:" >&2
	api GET /bans >&2
	exit 1
fi

# --- Egress guard: default-deny allowlist in prevent, count-only in monitor ----------------------------------------
kill "$EDGE_PID" 2>/dev/null || true
wait "$EDGE_PID" 2>/dev/null || true
unset EDGE_PID
cat > "$WORK/modules.json" <<'EOF'
{"version":1,"profile":"net-guard","packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":1000000,"maxNewConnectionsPerSec":1000000,"portScanThreshold":1000,"banDurationMinutes":5}},"egress-guard":{"mode":"prevent","settings":{"defaultDeny":true}}}}
EOF
cat > "$WORK/network.json" <<'EOF'
{"mode":"prevent","defaultAction":"drop","zones":{"lan":{"interfaces":["cli0"]},"dmz":{"interfaces":["srv0"]}},"rules":[{"name":"lan-to-dmz","from":"lan","to":"dmz","protocol":"any","action":"accept"}],"egress":{"defaultAction":"drop","rules":[{"name":"allow-web","from":"lan","to":"dmz","protocol":"tcp","ports":["8080"],"destinations":["10.0.1.2"],"action":"accept"}]}}
EOF
"$BIN" --config "$WORK/modules.json" --network-config "$WORK/network.json" --state-dir "$WORK/state" --socket "$SOCK" --confirm-window 60s >"$WORK/edge-egress.log" 2>&1 &
EDGE_PID=$!
for _ in $(seq 1 50); do
	if curl -fsS --unix-socket "$SOCK" "$API/healthz" >/dev/null 2>&1; then break; fi
	sleep 0.1
done
api GET /healthz >/dev/null
expect_status 202 POST /apply
expect_status 200 POST /confirm
expect_open 8080 "egress allowlist allows 8080"
expect_closed 9090 "egress default-deny blocks 9090 despite forward accept"

# Switch egress-guard to monitor: traffic must be counted but not dropped.
cat > "$WORK/modules.json" <<'EOF'
{"version":1,"profile":"net-guard","packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":1000000,"maxNewConnectionsPerSec":1000000,"portScanThreshold":1000,"banDurationMinutes":5}},"egress-guard":{"mode":"monitor","settings":{"defaultDeny":true}}}}
EOF
expect_status 202 POST /apply
expect_status 200 POST /confirm
expect_open 9090 "egress monitor mode does not drop"
expect_open 8080 "egress monitor mode allows 8080"

# --- L7 (CrowdSec) → edge bridge: decisions become edge bans and cut transit before services -------------------------
kill "$EDGE_PID" 2>/dev/null || true
wait "$EDGE_PID" 2>/dev/null || true
unset EDGE_PID
cat > "$WORK/modules.json" <<'EOF'
{"version":1,"profile":"net-guard","packs":{"l4-flow":{"mode":"prevent","settings":{"synFloodPps":1000000,"maxNewConnectionsPerSec":1000000,"portScanThreshold":1000,"banDurationMinutes":5}}}}
EOF
cat > "$WORK/network.json" <<'EOF'
{"mode":"prevent","defaultAction":"drop","zones":{"lan":{"interfaces":["cli0"]},"dmz":{"interfaces":["srv0"]}},"rules":[{"name":"allow-web","from":"lan","to":"dmz","protocol":"tcp","ports":["8080","9090"],"action":"accept"}]}
EOF
cat > "$WORK/bridge.mjs" <<'EOF'
import { pathToFileURL } from "node:url";
const { syncEdgeOnce } = await import(
	pathToFileURL(process.env.EDGE_SYNC_MODULE || "/opt/backend/nginxions/integrations/crowdsec/edge-sync.js").href
);
const [socketPath, mode] = process.argv.slice(2);
const decisions =
	mode === "add-ip"
		? [
				{ origin: "crowdsec", scenario: "nginxions/openappsec-prevent", type: "ban", scope: "Ip", value: "10.0.0.2", duration: "30s", simulated: false },
				{ origin: "crowdsec", scenario: "duplicate-longer", type: "ban", scope: "Ip", value: "10.0.0.2", duration: "1m" },
				{ origin: "crowdsec", scenario: "simulated", type: "ban", scope: "Ip", value: "10.0.0.3", duration: "1m", simulated: true },
			]
		: mode === "add-cidr"
			? [{ origin: "cscli", scenario: "nginxions/manual", type: "ban", scope: "Range", value: "10.0.0.0/24", duration: "30s" }]
			: [];
const result = await syncEdgeOnce({
	socketPath,
	fetchDecisions: async () => decisions,
	now: () => Date.now(),
	skip: [],
	log: { warn(message) { console.error(message); }, info() {} },
});
console.log(JSON.stringify(result));
EOF
"$BIN" --config "$WORK/modules.json" --network-config "$WORK/network.json" --state-dir "$WORK/state" --socket "$SOCK" --confirm-window 60s >"$WORK/edge-bridge.log" 2>&1 &
EDGE_PID=$!
for _ in $(seq 1 50); do
	if curl -fsS --unix-socket "$SOCK" "$API/healthz" >/dev/null 2>&1; then break; fi
	sleep 0.1
done
api GET /healthz >/dev/null
expect_status 202 POST /apply
expect_status 200 POST /confirm
expect_open 8080 "before L7 bridge ban"
expect_open 9090 "before L7 bridge ban"

out=$(node "$WORK/bridge.mjs" "$SOCK" add-ip)
case "$out" in *'"added":1'*'"failed":0'*) ;; *) echo "FAIL: bridge add-ip result: $out" >&2; exit 1 ;; esac
if ! api GET /bans | grep -q 'crowdsec:crowdsec:duplicate-longer'; then
	echo "FAIL: bridge did not pick the longest CrowdSec decision:" >&2
	api GET /bans >&2
	exit 1
fi
expect_closed 8080 "L7 CrowdSec ban projected to edge"
expect_closed 9090 "L7 CrowdSec ban projected to edge"
# Second identical round must be idempotent (no re-add/refresh churn).
out=$(node "$WORK/bridge.mjs" "$SOCK" add-ip)
case "$out" in *'"added":0'*'"removed":0'*'"failed":0'*) ;; *) echo "FAIL: bridge second round should be a no-op: $out" >&2; exit 1 ;; esac
if ! api GET /status | grep -q '"action":"ban"'; then
	echo "FAIL: edge audit history has no ban entry for the bridge ban:" >&2
	api GET /status >&2
	exit 1
fi

# A ban that is not owned by the bridge ("manual") must survive the bridge; a removed L7 decision unblocks.
out=$(node "$WORK/bridge.mjs" "$SOCK" clear)
case "$out" in *'"removed":1'*'"failed":0'*) ;; *) echo "FAIL: bridge clear result: $out" >&2; exit 1 ;; esac
expect_open 8080 "after L7 decision removal"
expect_status 201 POST /bans '{"ip":"10.0.0.2","ttlSeconds":30,"reason":"manual"}'
out=$(node "$WORK/bridge.mjs" "$SOCK" clear)
case "$out" in *'"removed":0'*'"failed":0'*) ;; *) echo "FAIL: bridge must not remove foreign bans: $out" >&2; exit 1 ;; esac
expect_closed 8080 "foreign manual ban preserved"
expect_status 200 DELETE /bans/10.0.0.2
expect_open 8080 "manual ban removed"

# CIDR (CrowdSec Range) decision: nftables interval set drops the whole range; XDP ignores it without failing.
out=$(node "$WORK/bridge.mjs" "$SOCK" add-cidr)
case "$out" in *'"added":1'*'"failed":0'*) ;; *) echo "FAIL: bridge add-cidr result: $out" >&2; exit 1 ;; esac
if ! api GET /bans | grep -q '10.0.0.0/24'; then
	echo "FAIL: CIDR ban was not created:" >&2
	api GET /bans >&2
	exit 1
fi
expect_closed 8080 "L7 Range/CIDR ban blocks transit"
out=$(node "$WORK/bridge.mjs" "$SOCK" clear)
case "$out" in *'"removed":1'*'"failed":0'*) ;; *) echo "FAIL: bridge clear-cidr result: $out" >&2; exit 1 ;; esac
expect_open 8080 "after CIDR ban removal"

# Core open-appsec → edge path (no CrowdSec): source-ban event → POST /bans with openappsec: reason → drop.
cat > "$WORK/openappsec-bans.mjs" <<'EOF'
import { pathToFileURL } from "node:url";
const { syncSourceBans } = await import(
	pathToFileURL(process.env.OPENAPPSEC_BANS_MODULE || "/opt/backend/nginxions/waf/source-bans.js").href
);
const [socketPath] = process.argv.slice(2);
const result = await syncSourceBans([{ src: "10.0.0.2", ttlSeconds: 30 }], {
	socketPath,
	log: { warn(message) { console.error(message); }, info() {} },
});
console.log(JSON.stringify(result));
EOF
out=$(node "$WORK/openappsec-bans.mjs" "$SOCK")
case "$out" in *'"added":1'*'"failed":0'*) ;; *) echo "FAIL: open-appsec ban sync result: $out" >&2; exit 1 ;; esac
if ! api GET /bans | grep -q 'openappsec:source-ban'; then
	echo "FAIL: open-appsec ban reason missing:" >&2
	api GET /bans >&2
	exit 1
fi
expect_closed 8080 "open-appsec source ban projected to edge"
expect_status 200 DELETE /bans/10.0.0.2
expect_open 8080 "after open-appsec ban removal"

echo "PRIVILEGED_FORWARD_INTEGRATION_OK"
