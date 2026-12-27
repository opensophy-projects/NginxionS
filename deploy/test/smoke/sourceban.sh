# shellcheck shell=sh disable=SC2154  # variables and helpers of deploy/test/smoke.sh, which sources it
# Smoke group «sourceban»: a source banned by our open-appsec (own WAF policy) reaches the core edge API.
# The stack runs with a fake edge socket (scripts/fake-edge.mjs, deploy/test/compose.edge-bans.yaml): the backend
# tails /ext/appsec-logs/nginxions-source-bans.jsonl and POSTs /bans with reason openappsec:source-ban. Real kernel
# enforcement of that ban is covered by scripts/test-edge-privileged.sh.

step "Source ban → edge: fake edge socket is mounted"
[ -S /edge-bans/edge.sock ] || fail "fake edge socket is not mounted at /edge-bans/edge.sock"

ensure_waf_on
SQLI="/?id=1%27%20OR%20%271%27=%271"
client_ip=$(hostname -i | awk '{print $1}')
started() { $CURL "$ADMIN/api/nginxions/services/$1" 2>/dev/null | grep -o '"startedAt": *"[^"]*"'; }

step "Source ban → edge: enable the agent source ban (2 refusals in 1 min, ban 1 min) via API"
nginxions_before=$(started nginxions)
$CURL -X PUT -H 'Content-Type: application/json' "$ADMIN/api/nginxions/waf/agent" \
  -d '{"fail_open": {"enabled": true, "timeout_ms": 50}, "source_ban": {"enabled": true, "events": 2, "minutes": 1, "durationMinutes": 1}}' \
  | grep -q '"restarting": *true' || fail "saving agent settings with source_ban did not restart the agent"
for i in $(seq 1 60); do
  agent=$($CURL "$ADMIN/api/nginxions/waf/agent" 2>/dev/null || true)
  compact=$(echo "$agent" | tr -d ' \n')
  case "$compact" in
    *'"sourceBan":{"enabled":true'*)
      case "$compact" in *'"restartRequired":false'*) break ;; esac
      ;;
  esac
  [ "$i" = 60 ] && fail "the agent did not apply source ban settings: $agent"
  sleep 2
done

step "Source ban → edge: the agent restarts nginxions after applying settings"
for i in $(seq 1 60); do
  now=$(started nginxions || true)
  [ -n "$now" ] && [ "$now" != "$nginxions_before" ] && break
  [ "$i" = 60 ] && fail "nginxions was not restarted after the agent: $now"
  sleep 2
done
for i in $(seq 1 60); do
  $CURL "$ADMIN/api/nginxions/waf" 2>/dev/null | grep -q '"reachable": *true' && break
  [ "$i" = 60 ] && fail "the agent is not reachable after the source ban settings restart"
  sleep 2
done
wait_status "$SQLI" 403 "SQLi is blocked after the source ban settings restart"

step "Source ban → edge: repeated blocked attacks trigger the agent source ban and a POST /bans to edge"
line=""
for i in $(seq 1 40); do
  status "$SQLI" > /dev/null || true
  line=$(grep '"reason":"openappsec:source-ban"' /edge-bans/requests.jsonl 2>/dev/null | head -1 || true)
  [ -n "$line" ] && break
  sleep 1
done
[ -n "$line" ] || fail "backend did not POST openappsec source ban to edge: $(cat /edge-bans/requests.jsonl 2>/dev/null || true)"
echo "$line" | grep -q "\"ip\":\"$client_ip\"" || fail "source ban IP is not the tester ($client_ip): $line"
ttl=$(echo "$line" | sed -n 's/.*"ttlSeconds":\([0-9]*\).*/\1/p')
[ -n "$ttl" ] && [ "$ttl" -ge 30 ] && [ "$ttl" -le 120 ] || fail "unexpected source ban TTLSeconds: $line"
echo "$line" | grep -q '"method":"POST"' || fail "expected POST /bans: $line"

step "Source ban → edge: edge ban has the openappsec reason and source ban is active in the agent"
wait_status / 403 "a normal request from the banned source is refused by the agent"
line=$(grep '"reason":"openappsec:source-ban"' /edge-bans/requests.jsonl | head -1)
echo "$line" | grep -q "$client_ip" || fail "openappsec ban for $client_ip disappeared: $line"
