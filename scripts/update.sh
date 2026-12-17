#!/usr/bin/env bash
# Host-side updater for installer-managed Linux deployments. Daily opt-in and separate one-shot requests.
set -euo pipefail
umask 077

scripts_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=scripts/install-lib.sh
. "$scripts_dir/install-lib.sh"

install_dir=/opt/nginxions
mode=daily
if [[ ${1:-} = --manual || ${1:-} = --now ]]; then mode=${1#--}; shift; fi
if (( $# )); then
  [[ $# = 2 && $1 = --dir ]] || fail "Usage: $0 [--manual|--now] [--dir /opt/nginxions]"
  install_dir=$2
fi
lock_install_dir
[[ -f "$install_dir/.docker-id" ]] || fail "No installer-managed Docker deployment found."
require_local_docker
[[ $(docker_id) = "$(<"$install_dir/.docker-id")" ]] || fail "This installation belongs to another Docker Engine."

dotenv=$install_dir/deploy/.env
current=$(sed -n 's/^NGINXIONS_VERSION=//p' "$dotenv")
registry=$(sed -n 's/^NGINXIONS_REGISTRY=//p' "$dotenv")
# Automatic updates are for stable releases from a single registry. Keep develop and local builds pinned.
stable_release_tag "$current" || { [[ $mode != now ]] || fail "A stable installation is required."; exit 0; }
[[ "$registry" =~ ^docker\.io/[a-z0-9][a-z0-9_-]*$ ]] || fail "Invalid release registry."
container=$("${compose[@]}" ps -q nginxions)
[[ "$container" =~ ^[0-9a-f]{64}$ ]] || { [[ $mode != now ]] || fail "Start the stack before updating."; exit 0; }
enabled() { [[ $(docker exec "$container" cat /data/nginxions/auto-update 2>/dev/null) = true ]]; }
# Only fixed commands run inside the application container, as its normal user.
# No host path, command, registry or image is taken from the panel.
if [[ $mode = manual ]]; then
  request=$(docker exec "$container" sh -ec '
    cd /data/nginxions
    touch updater-ready
    if [ -f update-now ]; then head -c 100 update-now; fi
  ')
  [[ $request =~ ^queued[[:space:]](V[0-9.]+)[[:space:]]([1-9][0-9]{9})$ ]] || exit 0
  requested=${BASH_REMATCH[1]}
  stamp=${BASH_REMATCH[2]}
  stable_release_tag "$requested" || exit 0
  age=$(( $(date +%s) - stamp ))
  (( age >= 0 && age < 120 )) || exit 0
  report() {
    local target
    target=$("${compose[@]}" ps -q nginxions) || return 1
    [[ "$target" =~ ^[0-9a-f]{64}$ ]] || return 1
    docker exec "$target" sh -ec '
      cd /data/nginxions
      umask 077
      temp=$(mktemp .update-status.XXXXXXXX)
      echo "$1 $2 $3" > "$temp"
      mv -f "$temp" update-now
    ' sh "$1" "$requested" "$stamp"
  }
  report installing
  outcome=failed
elif [[ $mode = daily ]]; then
  enabled || exit 0
fi

staged=$(mktemp -- "$install_dir/deploy/.env.update.XXXXXXXX")
finish() {
  rm -f -- "$staged"
  if [[ $mode = manual ]]; then report "$outcome" || true; fi
}
trap finish EXIT
manifest=$(curl --disable --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
  --connect-timeout 10 --max-time 30 --max-filesize 4096 \
  https://github.com/opensophy-projects/NginxionS/releases/latest/download/nginxions-release.env)
mapfile -t fields <<< "$manifest"
[[ ${#fields[@]} = 5 ]] || fail "Invalid release manifest."
next=${fields[0]#version=}
nginxions_digest=${fields[2]#nginxions=}
appsec_digest=${fields[3]#nginxions_openappsec=}
expected_deploy=${fields[4]#deployment=}
stable_release_tag "$next" && [[ "${fields[0]}" = "version=$next" && "$next" = V* ]] \
  && [[ "${fields[1]}" = "registry=$registry" && "${fields[2]}" = "nginxions=$nginxions_digest" \
  && "${fields[3]}" = "nginxions_openappsec=$appsec_digest" && "${fields[4]}" = "deployment=$expected_deploy" \
  && "$nginxions_digest" =~ ^sha256:[0-9a-f]{64}$ && "$appsec_digest" =~ ^sha256:[0-9a-f]{64}$ \
  && "$expected_deploy" =~ ^[0-9a-f]{64}$ ]] || fail "Invalid release version, registry or digest."

if [[ $mode = manual && "$requested" != "$next" ]]; then fail "The latest release changed. Check again."; fi
IFS=. read -r current_major current_minor current_patch <<< "${current:1}"
IFS=. read -r next_major next_minor next_patch <<< "${next:1}"
if (( next_major != current_major )); then
  outcome=incompatible
  [[ $mode != now ]] || fail "A major upgrade requires manual deployment."
  exit 0
fi
if (( next_minor < current_minor ||
  (next_minor == current_minor && next_patch <= current_patch) )); then exit 0; fi
# Stage both version pins together. Only the reviewed CrowdSec patch can
# differ from the installed deployment, and only on an explicit request.
old_cs=$(sed -n 's/^CROWDSEC_VERSION=//p' "$dotenv")
new_cs=$old_cs
before=$(sha256sum < "$dotenv")
cp -- "$dotenv" "$staged"
set_deployment_env "$staged" NGINXIONS_VERSION "$next"
if [[ $mode != daily && "$current" = V1.0.0 && "$old_cs" = v1.8.2 ]]; then
  new_cs=v1.8.3
  set_deployment_env "$staged" CROWDSEC_VERSION "$new_cs"
fi
if [[ $(deployment_fingerprint "$install_dir/deploy" "$staged") != "$expected_deploy" ]]; then
  outcome=incompatible
  printf '%s\n' "$next requires an update of the deployment files. See the release notes."
  [[ $mode != now ]] || exit 1
  exit 0
fi
if [[ -f "$install_dir/.update-failed" && $(<"$install_dir/.update-failed") = "$next" ]]; then
  fail "$next was already attempted. See journalctl -u nginxions-update.service before retrying."
fi

bash "$install_dir/deploy/broker/manage.sh" check nginxions || fail "Host broker unavailable; keeping current deployment."
resolved=$(CROWDSEC_VERSION="$new_cs" NGINXIONS_VERSION="$next" "${compose[@]}" config --images)
for image in nginxions nginxions-openappsec; do
  grep -Fxq -- "$registry/$image:$next" <<< "$resolved" || fail "Compose does not use the expected project images."
  docker image inspect "$registry/$image:$current" > /dev/null || fail "The current local image is required for rollback."
done

pull_release_image() {
  local image=$1 src="$registry/$1@$2" target="$registry/$1:$next" id existing
  docker pull --platform linux/amd64 "$src"
  id=$(docker image inspect --format '{{.Id}}' "$src")
  if existing=$(docker image inspect --format '{{.Id}}' "$target" 2>/dev/null); then
    [[ "$existing" = "$id" ]] || fail "Existing release tag has a different image: $image:$next"
    return
  fi
  docker image tag "$src" "$target"
  record_image "$target" "$id"
}

if [[ $new_cs != "$old_cs" ]]; then
  cs=docker.io/crowdsecurity/crowdsec
  grep -Fxq -- "$cs:$new_cs" <<< "$resolved" || fail "Unexpected CrowdSec image."
  docker image inspect "$cs:$old_cs" > /dev/null || fail "CrowdSec rollback image missing."
  pinned="$cs@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42"
  docker pull --platform linux/amd64 "$pinned"
  cs_id=$(docker image inspect --format '{{.Id}}' "$pinned")
  if existing=$(docker image inspect --format '{{.Id}}' "$cs:$new_cs" 2>/dev/null); then
    [[ "$existing" = "$cs_id" ]] || fail "Existing CrowdSec tag has a different image."
  else
    docker image tag "$pinned" "$cs:$new_cs"
    record_image "$cs:$new_cs" "$cs_id"
  fi
fi
pull_release_image nginxions "$nginxions_digest"
pull_release_image nginxions-openappsec "$appsec_digest"
# Honour an opt-out while downloads were in progress.
if [[ $mode = daily ]]; then enabled || exit 0; fi

[[ $(sha256sum < "$dotenv") = "$before" ]] || fail "Deployment settings changed during download. Check again."
printf '%s\n' "$next" > "$install_dir/.update-failed"
if CROWDSEC_VERSION="$new_cs" NGINXIONS_VERSION="$next" "${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 420 \
  && [[ $(sha256sum < "$dotenv") = "$before" ]] && mv -fT -- "$staged" "$dotenv"; then
  rm -- "$install_dir/.update-failed"
  outcome=updated
  printf 'NginxionS updated to %s.\n' "$next"
else
  CROWDSEC_VERSION="$old_cs" NGINXIONS_VERSION="$current" "${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 420 \
    || fail "$next did not start, and Compose could not restore $current."
  outcome=restored
  fail "Could not complete the upgrade to $next. Compose restored the previous images ($current)."
fi
