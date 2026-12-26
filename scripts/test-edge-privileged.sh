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
	-v "$root/edge:/src" -w /src \
	"$image" sh -ec '
		apk add -q nftables iproute2 curl >/dev/null
		go build -o /tmp/nginxions-edge ./cmd/nginxions-edge
		go test ./internal/capture -run TestCaptureLoopbackPrivileged -v
		sh test/forward-integration.sh /tmp/nginxions-edge
	'
