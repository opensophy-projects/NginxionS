#!/usr/bin/env bash
# Install an independent socket-activated Docker broker for one local Compose project.
set -euo pipefail
action=${1:-install}
project=${2:-nginxions}
[[ $project =~ ^[a-z0-9][a-z0-9_-]{0,62}$ && $# -le 2 ]] || exit 2
dir="/usr/local/lib/nginxions-broker/$project"
unit="nginxions-broker-$project"
units=/etc/systemd/system
rpc="/run/nginxions-broker/$project"
src=$(cd -- "$(dirname -- "$0")" && pwd -P)
check() { curl --fail --silent --show-error --max-time 8 --unix-socket "$rpc/engine.sock" http://localhost/healthz >/dev/null; }
# Integration suites use a per-project broker installed on their disposable GitHub runner.
if [[ $action == prepare ]]; then
  if [[ ${GITHUB_ACTIONS:-} == true ]]; then
    exec sudo -- bash "$src/manage.sh" install "$project"
  fi
  systemctl is-active --quiet "nginxions-broker-$project.socket" || {
    echo "Install the host broker first: sudo bash deploy/broker/manage.sh install $project" >&2
    exit 1
  }
  exit 0
fi
if [[ $action == check ]]; then check; exit; fi
[[ $EUID == 0 ]] || { echo "Run the broker installer on the Docker host with sudo." >&2; exit 1; }
case "$action" in
  install)
    command -v curl >/dev/null
    command -v systemctl >/dev/null
    [[ -x /usr/bin/python3 ]] || exit 1
    if [[ ! -f "$dir/.managed" ]]; then
      for path in "$dir" "$units/$unit.socket" "$units/$unit@.service"; do
        [[ ! -e "$path" && ! -L "$path" ]] || { echo "Unmanaged path: $path" >&2; exit 1; }
      done
      install -d -m 0755 "$dir"
      touch "$dir/.managed"
    fi
    tmp=$(mktemp "$dir/.broker.XXXXXXXX")
    trap 'rm -f -- "$tmp"' EXIT
    install -m 0644 "$src/broker.py" "$tmp"
    mv -fT "$tmp" "$dir/broker.py"
    cat > "$units/$unit.socket" <<EOF
[Unit]
Description=NginxionS restricted control socket for $project
Before=docker.service

[Socket]
ListenStream=$rpc/engine.sock
SocketMode=0600
DirectoryMode=0700
Accept=yes
MaxConnections=16
TriggerLimitIntervalSec=0
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
EOF
    cat > "$units/$unit@.service" <<EOF
[Unit]
Description=NginxionS broker request for $project

[Service]
ExecStart=/usr/bin/python3 -IB $dir/broker.py $project
StandardInput=socket
StandardOutput=null
StandardError=journal
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$rpc
UMask=0077
RuntimeMaxSec=45
MemoryMax=160M
TasksMax=4
EOF
    systemctl daemon-reload
    systemctl enable --now "$unit.socket"
    check
    ;;
  remove)
    [[ -f "$dir/.managed" ]] || exit 0
    systemctl disable --now "$unit.socket"
    systemctl stop "$unit@*.service"
    rm -f -- "$units/$unit.socket" "$units/$unit@.service" "$dir/broker.py" "$dir/.managed" "$rpc"/limit-*
    rmdir -- "$dir"
    if [[ -d "$rpc" ]]; then rmdir -- "$rpc"; fi
    systemctl daemon-reload
    ;;
  *) exit 2 ;;
esac
