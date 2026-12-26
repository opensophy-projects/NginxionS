#!/usr/bin/env bash
# Runs the privileged edge integration tests in a throwaway privileged Alpine container:
#   - netns/veth forwarding policy, apply/confirm/rollback and bans (edge/test/forward-integration.sh)
#   - AF_PACKET capture on loopback (go test ./internal/capture -run Loopback)
# Not part of the default fast CI (needs a privileged runner); run locally or on a dedicated host.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
image="${EDGE_PRIVILEGED_IMAGE:-golang:1.25-alpine}"
docker run --rm --privileged \
	-e NGINXIONS_PRIVILEGED=1 \
	-v "$root/edge:/src" \
	-v "$root/nginxions/backend/nginxions:/opt/backend/nginxions:ro" \
	-e EDGE_SYNC_MODULE=/opt/backend/nginxions/crowdsec/edge-sync.js \
	-w /src \
	"$image" sh -ec '
		apk add -q nftables iproute2 curl tcpdump clang llvm linux-headers xdp-tools bpftool suricata nodejs >/dev/null
		mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
		go build -o /tmp/nginxions-edge ./cmd/nginxions-edge
		go test ./internal/capture -run TestCaptureLoopbackPrivileged -v
		clang -O2 -g -target bpf -c bpf/xdp_l4.c -o /tmp/xdp_l4.o
		NGINXIONS_XDP_OBJECT=/tmp/xdp_l4.o go test ./internal/enforcer -run TestXDPL4Privileged -v
		sh test/forward-integration.sh /tmp/nginxions-edge
	'
