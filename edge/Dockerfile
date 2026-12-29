FROM golang:1.25-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/nginxions-edge ./cmd/nginxions-edge

FROM alpine:3.24 AS bpf-build
RUN apk add --no-cache clang llvm linux-headers
COPY bpf/xdp_l4.c /bpf/xdp_l4.c
RUN mkdir -p /out && clang -O2 -g -target bpf -c /bpf/xdp_l4.c -o /out/xdp_l4.o

# Core edge image: no external engines (Suricata, CrowdSec, ClamAV). Optional integrations have their own builds.
FROM alpine:3.24
RUN apk add --no-cache nftables ca-certificates bpftool iproute2
COPY --from=build /out/nginxions-edge /usr/local/bin/nginxions-edge
COPY --from=bpf-build /out/xdp_l4.o /usr/lib/nginxions-edge/xdp_l4.o
RUN mkdir -p /var/lib/nginxions/edge /run/nginxions-edge
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint -- the edge daemon needs NET_ADMIN/NET_RAW/BPF for nftables and XDP; the systemd unit sets capabilities and hardening
ENTRYPOINT ["/usr/local/bin/nginxions-edge"]
