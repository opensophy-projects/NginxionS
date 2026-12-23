#!/bin/bash

HTTP_TRANSACTION_HANDLER_SERVICE="install-cp-nano-service-http-transaction-handler.sh"
ATTACHMENT_REGISTRATION_SERVICE="install-cp-nano-attachment-registration-manager.sh"
ORCHESTRATION_INSTALLATION_SCRIPT="install-cp-nano-agent.sh"
CACHE_INSTALLATION_SCRIPT="install-cp-nano-agent-cache.sh"
PROMETHEUS_INSTALLATION_SCRIPT="install-cp-nano-service-prometheus.sh"
NGINX_CENTRAL_MANAGER_INSTALLATION_SCRIPT="install-cp-nano-central-nginx-manager.sh"

var_proxy=
var_mode="--hybrid_mode"
var_ignore=
active_watchdog_pid=

cleanup() {
    local signal="$1"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Signal ${signal} was received, exiting gracefully..." >&2
    if [ -n "${active_watchdog_pid}" ] && ps -p ${active_watchdog_pid} > /dev/null 2>&1; then
        kill -TERM ${active_watchdog_pid} 2>/dev/null || true
        wait ${active_watchdog_pid} 2>/dev/null || true
    fi
    echo "Cleanup completed. Exiting now." >&2
    exit 0
}

trap 'cleanup SIGTERM' SIGTERM
trap 'cleanup SIGINT' SIGINT

if [ ! -f /nano-service-installers/$ORCHESTRATION_INSTALLATION_SCRIPT ]; then
    echo "Error: agent installation package doesn't exist."
    exit 1
fi

# NginxionS: local-only agent. The cloud options of upstream (--token, --fog, AGENT_TOKEN) are refused:
# the orchestration always runs in hybrid_mode (= --standalone in the open-appsec docs) and loads local_policy.yaml.
while true; do
    if [ -z "$1" ]; then
        break
    elif [ "$1" == "--proxy" ]; then
        shift
        var_proxy="$1"
    elif [ "$1" == "--hybrid-mode" ] || [ "$1" == "--standalone" ]; then
        var_mode="--hybrid_mode"
    elif [ "$1" == "--no-upgrade" ]; then
        var_ignore="--ignore all"
    elif [ "$1" == "--token" ] || [ "$1" == "--fog" ]; then
        echo "NginxionS: cloud option $1 is not supported" >&2
        exit 1
    fi
    shift
done

orchestration_service_installation_flags="--container_mode --skip_registration"
if [ -n "$var_proxy" ]; then
    orchestration_service_installation_flags="$orchestration_service_installation_flags --proxy $var_proxy"
fi

if [ -n "$var_mode" ]; then
    orchestration_service_installation_flags="$orchestration_service_installation_flags $var_mode"
fi
if [ -n "$var_ignore" ]; then
    orchestration_service_installation_flags="$orchestration_service_installation_flags $var_ignore"
fi


/nano-service-installers/$ORCHESTRATION_INSTALLATION_SCRIPT --install $orchestration_service_installation_flags

if [ -f /var/run/secrets/kubernetes.io/serviceaccount/token ]; then
    /etc/cp/orchestration/k8s-check-update-listener.sh &
fi

/nano-service-installers/$ATTACHMENT_REGISTRATION_SERVICE --install
/nano-service-installers/$CACHE_INSTALLATION_SCRIPT --install
/nano-service-installers/$HTTP_TRANSACTION_HANDLER_SERVICE --install

if [ "$PROMETHEUS" == "true" ]; then
    /nano-service-installers/$PROMETHEUS_INSTALLATION_SCRIPT --install
fi

if [ "$CENTRAL_NGINX_MANAGER" == "true" ]; then
    /nano-service-installers/$NGINX_CENTRAL_MANAGER_INSTALLATION_SCRIPT --install
fi

# NginxionS: no intelligence service and CrowdSec auxiliary service of the vendor of the agent (prebuilt, no sources, a cloud
# behind them); NginxionS runs CrowdSec with its own bouncer

# NginxionS: the HTTP transaction handler installer has already loaded waap.data from the model archive.

touch /etc/cp/watchdog/wd.startup
/etc/cp/watchdog/cp-nano-watchdog >/dev/null 2>&1 &
active_watchdog_pid=$!
while true; do
    if [ -f /tmp/restart_watchdog ]; then
        rm -f /tmp/restart_watchdog
        kill -9 ${active_watchdog_pid}
    fi
    if [ ! "$(ps -f | grep cp-nano-watchdog | grep ${active_watchdog_pid})" ]; then
        /etc/cp/watchdog/cp-nano-watchdog >/dev/null 2>&1 &
        active_watchdog_pid=$!
    fi
    sleep 5
done
