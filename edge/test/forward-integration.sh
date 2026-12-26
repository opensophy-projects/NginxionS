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

echo "PRIVILEGED_FORWARD_INTEGRATION_OK"
