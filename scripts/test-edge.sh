#!/usr/bin/env bash
# go vet and go test of nginxions-edge (ADR-0013), in the Go image of deploy/openappsec/Dockerfile.
# The edge module uses only the standard library and runs without the network.
set -euo pipefail
cd "$(dirname "$0")/.."

image=$(grep -o 'docker.io/library/golang:[^ ]*' deploy/openappsec/Dockerfile | head -1)
[ -n "$image" ] || { echo "no golang image in deploy/openappsec/Dockerfile"; exit 1; }

for i in 1 2 3 4; do
  docker image inspect "$image" > /dev/null 2>&1 && break
  docker pull -q "$image" && break
  [ "$i" = 4 ] && { echo "could not pull $image"; exit 1; }
  echo "pull of $image failed, retry in $((i * 5)) s"
  sleep $((i * 5))
done

docker run --rm --network none -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
  -v "$PWD/edge:/app:ro" -w /app "$image" sh -ec '
    export GOFLAGS=-mod=readonly GOCACHE=/tmp/gocache
    # core: no external engines; optional integrations are isolated behind the suricata build tag
    go vet ./...
    go test ./...
    go vet -tags suricata ./...
    go test -tags suricata ./...
'
