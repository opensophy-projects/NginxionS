#!/usr/bin/env bash
# Install an independent socket-activated Docker broker for one local Compose project.
set -euo pipefail
action=${1:-install}
project=${2:-nginxions}
[[ $project =~ ^[a-z0-9][a-z0-9_-]{0,62}$ && $# -le 2 ]] || exit 2
dir="/usr/local/lib/nginxions-broker/$project"
unit="nginxions-broker-$project"
units=/etc/systemd/system
state="/run/nginxions-broker/$project"
volume="${project}_broker-rpc"
rpc="$dir/v/rpc.sock"
# NginxionS: nginxions-control runs without root; its group gets the socket (0660), never the world
control_gid="${NGINXIONS_CONTROL_GID:-1000}"
src=$(cd -- "$(dirname -- "$0")" && pwd -P)
check() { curl --fail --silent --show-error --max-time 8 --unix-socket "$rpc" http://localhost/healthz >/dev/null; }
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
    # An external Docker volume survives Compose down and holds only the restricted socket.
    # Refuse pre-existing bind-backed volumes and volumes belonging to another installation.
    docker volume create --driver local --label "nginxions.broker.project=$project" "$volume" >/dev/null
    identity=$(docker volume inspect -f '{{.Driver}}:{{len .Options}}:{{index .Labels "nginxions.broker.project"}}' "$volume")
    [[ $identity == "local:0:$project" ]] || { echo "Unmanaged broker volume: $volume" >&2; exit 1; }
    mountpoint=$(docker volume inspect -f '{{.Mountpoint}}' "$volume")
    [[ $mountpoint == /* && -d $mountpoint ]] || exit 1
    # systemd needs the volume filesystem before binding, also with a separate Docker data-root.
    mount_unit_path=$(/usr/bin/python3 -Ic 'import json, sys; print(json.dumps(sys.argv[1], ensure_ascii=False).replace("%", "%%"))' "$mountpoint")
    # Use a short socket pathname even when Docker's data-root has a long name.
    ln -sfnT -- "$mountpoint" "$dir/v"
    if [[ -f "$units/$unit.socket" ]] && ! grep -Fxq "ListenStream=$rpc" "$units/$unit.socket"; then
      systemctl stop "$unit.socket"
    fi
    tmp=$(mktemp "$dir/.broker.XXXXXXXX")
    trap 'rm -f -- "$tmp"' EXIT
    install -m 0644 "$src/broker.py" "$tmp"
    mv -fT "$tmp" "$dir/broker.py"
    cat > "$units/$unit.socket" <<EOF
[Unit]
Description=NginxionS restricted control socket for $project
Before=docker.service
RequiresMountsFor=$mount_unit_path

[Socket]
ListenStream=$rpc
SocketMode=0660
SocketGroup=$control_gid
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
RuntimeDirectory=nginxions-broker/$project
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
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
    if [[ -L "$dir/v" ]]; then
      docker volume rm "$volume" >/dev/null
      rm -- "$dir/v"
    fi
    rm -f -- "$units/$unit.socket" "$units/$unit@.service" "$dir/broker.py" "$dir/.managed" "$state"/limit-*
    rmdir -- "$dir"
    if [[ -d "$state" ]]; then rmdir -- "$state"; fi
    systemctl daemon-reload
    ;;
  *) exit 2 ;;
esac
