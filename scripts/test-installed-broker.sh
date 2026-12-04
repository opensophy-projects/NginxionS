#!/usr/bin/env bash
# Runs only against the newly installed stack on the disposable offline-bundle runner.
set -euo pipefail
installation=${1:?pass the CI installation directory}
[[ ${GITHUB_ACTIONS:-} == true && $installation =~ ^/var/tmp/nginxions-install-test\.[[:alnum:]]{8}/installed$ ]]
compose=(sudo docker compose --project-name nginxions --env-file "$installation/deploy/.env" -f "$installation/deploy/compose.yaml")
panel=$("${compose[@]}" ps -q nginxions)
test -n "$panel"
test "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$panel")" = "$installation/deploy"
unit=nginxions-broker-nginxions.socket
socket=/run/nginxions-broker/nginxions/engine.sock
systemctl is-active --quiet "$unit"

echo "Check actual mounts, including the completed init container"
ids=$("${compose[@]}" ps --all -q)
mapfile -t containers <<< "$ids"
docker inspect "${containers[@]}" | jq -e --arg dir "${socket%/*}" '
  all(.[];
    (.Config.Labels["com.docker.compose.service"] == "control") as $control |
    all(.Mounts[]; (.Source != "/var/run/docker.sock" and .Source != "/run/docker.sock")) and
    ([.Mounts[] | select(.Destination == "/run/nginxions-broker")] |
     if $control then length == 1 and .[0].Source == $dir and .[0].RW == false else length == 0 end)
  )' >/dev/null

echo "Check project isolation with a managed service belonging to a different project"
image=$(docker inspect -f '{{.Image}}' "$panel")
foreign=$(docker create --network none --label com.docker.compose.project=broker-test-other \
  --label com.docker.compose.service=nginxions --label nginxions.managed=true "$image")
cleanup() {
  docker rm -v "$foreign" >/dev/null
  sudo systemctl start "$unit"
}
trap cleanup EXIT
status=$(sudo curl --silent --show-error --max-time 10 --output /dev/null --write-out '%{http_code}' \
  --unix-socket "$socket" "http://localhost/containers/$foreign/json")
test "$status" = 403

echo "Read inventory, inspect and logs using the installed backend client; reload CrowdSec"
docker exec -i "$panel" node --input-type=module - <<'JS'
import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import control from "/app/nginxions/control/client.js";
const services = await control.listServices();
assert.deepEqual(services.map(row => row.service).sort(), ["clamav", "crowdsec", "nginxions", "openappsec", "postgres"]);
assert.equal((await control.getService("postgres")).health, "healthy");
const logs = await control.getLogs("postgres", { tail: 5 });
assert.ok(logs.some(row => row.line.length > 0));
// Startup can already have used the broker's ten-second CrowdSec cooldown.
const reload = () => control.reloadService("crowdsec");
const result = await reload().catch(async (err) => {
  if (!/Docker API POST \/containers\/[a-f0-9]+\/kill: 429\b/.test(err.message)) throw err;
  console.log("CrowdSec reload rate-limited; retrying once after the broker cooldown");
  await delay(10_000);
  return reload();
});
assert.deepEqual(result, { service: "crowdsec", reloaded: true });
JS

echo "Stop the broker, verify the panel still serves HTTP, then restore control without recreating the panel"
sudo systemctl stop "$unit"
docker exec -i "$panel" node --input-type=module - <<'JS'
import assert from "node:assert/strict";
import control from "/app/nginxions/control/client.js";
await assert.rejects(control.listServices, /Docker API unreachable/);
JS
curl --insecure --fail --silent --show-error --max-time 10 https://127.0.0.1:81/ >/dev/null
sudo systemctl start "$unit"
docker exec "$panel" node --input-type=module -e '
  import assert from "node:assert/strict";
  import control from "/app/nginxions/control/client.js";
  assert.equal((await control.getService("postgres")).health, "healthy");
'
