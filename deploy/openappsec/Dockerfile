# syntax=docker/dockerfile:1.29
# NginxionS open-appsec: one image, one container (nginxions-openappsec) with everything of the agent side, built from
# the sources of NginxionS in openappsec/ (build context "openappsec"; upstream commits they started from: sources.env):
#   - the agent (openappsec/agent), the changes of NginxionS marked "NginxionS:" in its code;
#   - its shared storage (openappsec/smartsync-shared-files) and tuning (openappsec/smartsync-tuning) services, Go;
#   - smartsync (openappsec/smartsync), Go: the learning of several servers put together, run on a manager only
#     (docs/adr/0012-nodes.md, 5c);
#   - nginxions-control (nginxions/backend/nginxions/control, build context "control"): the Docker API for the GUI,
#     run from this image as a container of its own (service "control" of deploy/compose.yaml), never in this one.
# nginxions-openappsec.sh starts and keeps them running. The container owns the network namespace nginxions joins, so
# the services listen on 127.0.0.1 ports there (port 80 is nginx's): shared storage 7811, tuning 7813, smartsync 7815.
#
#   docker build --build-context openappsec=openappsec --build-context control=nginxions/backend/nginxions/control \
#     -t nginxions-openappsec deploy/openappsec
#
# Base images pinned by digest (Renovate raises them). Alpine is the current release for the agent too: its CMake 4
# rejects the cmake_minimum_required (2.8.4) of the open-appsec sources, -DCMAKE_POLICY_VERSION_MINIMUM=3.5 lets it
# build them (built and checked on Alpine 3.24, GCC 15). The old Alpine 3.22 carried curl, zlib and sqlite with known
# vulnerabilities into the image.
# Go of the shared storage and tuning: their sources ask for 1.18, which has long been out of support (every CVE of
# its standard library since 2023). They build unchanged on a current release.
# the runtime base of the final stage: the agent built here, or an image of it (a quick local rebuild)
ARG AGENT_RUNTIME=agent

# ---------------------------------------------------------------- agent
FROM docker.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS agent-build
SHELL ["/bin/ash", "-eo", "pipefail", "-c"]
RUN apk add --no-cache build-base~=0.5 cmake~=4.2 git~=2.54 python3~=3.14 bash~=5.3 linux-headers~=7.0 \
        boost-dev~=1.84 openssl-dev~=3.5 pcre2-dev~=10.49 libxml2-dev~=2.13 gtest-dev~=1.17 curl-dev~=8.23 hiredis-dev~=1.3 redis~=8.8 \
        libmaxminddb-dev~=1.13 yq-go~=4.53 brotli-dev~=1.2 zlib-dev~=1.4 pax-utils~=1.3
# changes of NginxionS in the agent (grep "NginxionS:"): no cloud at all (no registration, no Fog, no message or
# download to a host of open-appsec, no token for the local services); rate limits for hosts of the local policy (no
# scheme) and its rules (no "action" and "match"); host:port of services; the feature dump for training. Its model
# (components/security_apps/waap/resources/waap.data) has the request headers of browsers
# (Sec-Fetch-*, Priority, client hints) among the clean headers of its signatures; a model uploaded in WAF -> Agent
# replaces it at the start of the agent.
COPY --from=openappsec agent/ /src/
WORKDIR /src
# the unit tests of the agent (C++, gtest) run here, one after another (in parallel two of them compete for the
# same sockets): the image is not built when one fails (issue 112)
RUN cmake -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_INSTALL_PREFIX=build_out . && \
    make -j"$(nproc)" install && \
    ctest --output-on-failure --timeout 300 && \
    make package && \
    mkdir -p /out/nano-service-installers && \
    cp build_out/install-*.sh /out/nano-service-installers/ && \
    cp build_out/entry.sh build_out/self_managed_openappsec_manifest.json /out/ && \
    scanelf -RBn --nobanner -F '%n' build_out | tr ',' '\n' | grep '^libboost_' | sort -u | sed 's/^/so:/' \
        > /out/boost.deps && \
    test -s /out/boost.deps && cat /out/boost.deps && \
    ls -la /out /out/nano-service-installers

# the runtime of the agent (as the upstream image: /entry.sh and /nano-service-installers/*.sh)
FROM docker.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS agent
ENV OPENAPPSEC_NANO_AGENT=TRUE
# no gdb (upstream: crash dumps by hand) and no brotli-dev (headers): the agent runs neither. No Python: the agent
# converts the Snort signatures of a policy with scripts/snort_to_ips_local.mjs (Node.js of the image below).
# Boost: only the libraries the binaries of the agent link (boost.deps, from scanelf in agent-build), not the package
# "boost", which installs every Boost library and with boost-python3 Python and SQLite
COPY --from=agent-build /out/boost.deps /tmp/boost.deps
# the day of the build (CI passes the UTC date): a new value rebuilds this layer, so "apk upgrade" takes the security
# fixes of Alpine at least daily; the build cache otherwise kept an old layer (OpenSSL 3.5.9-r0, 5 CVEs fixed in -r1)
ARG APK_REFRESH=
RUN echo "packages of ${APK_REFRESH:-this build}"
RUN apk upgrade --no-cache -a
# hadolint ignore=SC2046
RUN apk add --no-cache busybox~=1.37 zlib~=1.4 brotli~=1.2 bash~=5.3 libstdc++~=15.2 icu-libs~=78.1 curl~=8.23 \
        libunwind~=1.8 libxml2~=2.13 pcre2~=10.49 ca-certificates~=20261020 $(cat /tmp/boost.deps)
RUN rm /tmp/boost.deps && \
    if apk info -e python3 sqlite-libs; then echo "python3 or sqlite-libs in the agent image" >&2; exit 1; fi
COPY --from=agent-build /out/self_managed_openappsec_manifest.json /tmp/self_managed_openappsec_manifest.json
COPY --from=agent-build /out/nano-service-installers/ /nano-service-installers/
COPY --from=agent-build /out/entry.sh /entry.sh
RUN chmod +x /entry.sh /nano-service-installers/* && ln -s entry.sh cp-nano-agent

# ---------------------------------------------------------------- shared storage and tuning (Go)
# the same binaries and configs as their upstream images; modules are vendored under dependencies/
FROM docker.io/library/golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS go-build
# their libraries are raised in their go.mod over the ones of upstream (known vulnerabilities, docs/DEVSECOPS.md)
ENV GOMODCACHE=/vendor CGO_ENABLED=0 GOOS=linux GOTOOLCHAIN=local

FROM go-build AS shared-storage
COPY --from=openappsec smartsync-shared-files/ /app/
WORKDIR /app
RUN go build -ldflags="-w -s" -a -installsuffix cgo -o /out/app ./cmd/server/ && cp -r configs /out/configs

FROM go-build AS tuning
# tuning: no database password in its log (NginxionS: in its code)
COPY --from=openappsec smartsync-tuning/ /app/
WORKDIR /app
RUN go build -ldflags="-w -s" -a -installsuffix cgo -o /out/app ./cmd/server/ && cp -r configs /out/configs && \
    { [ ! -d api ] || cp -r api /out/api; }

FROM go-build AS smartsync
# standalone: REST /api/sync and a file lock, no Kafka, Redis or tenant of a cloud (NginxionS: the local tenant is the
# root of the storage, in its code)
COPY --from=openappsec smartsync/ /app/
WORKDIR /app
RUN go build -ldflags="-w -s" -a -installsuffix cgo -o /out/app ./cmd/server/ && cp -r configs /out/configs

# ---------------------------------------------------------------- the image
FROM ${AGENT_RUNTIME}
ARG NGINXIONS_BUILD_VERSION=develop
LABEL org.opencontainers.image.version=$NGINXIONS_BUILD_VERSION
# NginxionS: sqlite-libs 3.54.1 from Alpine 3.25 (the fixes of the FTS, R-Tree, changeset and WAL advisories; 3.24
# still ships 3.53.4). The same pin as nginxions/Dockerfile: musl-only, the soname is unchanged, apk checks the Alpine
# signature, the sha256 pins the exact file of the architecture of the build (the agent image is amd64 only today, but
# the pin must not break an arm64 build). Node.js, for nginxions-control (its own container, deploy/compose.yaml)
# and the Snort converter of the agent, is installed in the same layer.
RUN wget -q -t 5 -T 30 "https://cdn.alpinelinux.org/v3.25/main/$(apk --print-arch)/sqlite-libs-3.54.1-r0.apk" -O /tmp/sqlite-libs.apk && \
    case "$(apk --print-arch)" in \
      x86_64) printf '%s  %s\n' 5dfd76936e795efd988d6bad4949b8d20c410d6dc9dd256da884111f668f3915 /tmp/sqlite-libs.apk ;; \
      aarch64) printf '%s  %s\n' a7c1a639e294538e1ee773bbd8b13abb6c02bbd5400222f31d1627f4ca8e92ce /tmp/sqlite-libs.apk ;; \
      *) echo "no pinned sqlite-libs for this architecture" >&2; exit 1 ;; \
    esac > /tmp/sqlite-libs.sha256 && \
    sha256sum -c /tmp/sqlite-libs.sha256 && \
    apk add --no-cache /tmp/sqlite-libs.apk
RUN rm /tmp/sqlite-libs.apk /tmp/sqlite-libs.sha256
# Node.js for nginxions-control (its own container, deploy/compose.yaml) and the Snort converter of the agent
RUN apk add --no-cache nodejs~=24.22
COPY --from=shared-storage /out/ /opt/appsec-shared-storage/
COPY --from=tuning /out/ /opt/appsec-tuning/
COPY --from=smartsync /out/ /opt/appsec-smartsync/
COPY --from=control server.js watchdog.js learning.js tar.js /opt/nginxions-control/
RUN printf '{"type": "module"}\n' > /opt/nginxions-control/package.json && mkdir -p /db
# the settings of WAF -> Agent (fail-open), applied at every start of the agent; then the services
# the IPS signatures of NginxionS (CrowdSec virtual patching rules, scripts/update-ips-signatures.mjs): the local policy
# gives them to the IPS when a practice turns it on (policy_maker_utils.cc)
# NginxionS: the pristine copy of /etc/cp: the container runs with a read-only root filesystem and /etc/cp is a
# tmpfs (the agent installs its services there at every start); the entrypoint copies this into the tmpfs
COPY --from=openappsec agent/nginxions/ips-protections.json /etc/cp/nginxions/ips-protections.json
RUN cp -a /etc/cp /etc/cp-default
COPY agent/nginxions-entry.sh /nginxions-entry.sh
COPY nginxions-openappsec.sh /nginxions-openappsec.sh
RUN chmod 755 /nginxions-entry.sh /nginxions-openappsec.sh
LABEL org.opencontainers.image.source="https://github.com/opensophy-projects/NPMOS" \
      org.opencontainers.image.description="open-appsec agent, its learning services and nginxions-control for NginxionS"
# healthy while the agent listens; nginxions-openappsec.sh keeps every service running
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --start-interval=2s --retries=3 \
    CMD ["nc", "-z", "-w", "4", "127.0.0.1", "7777"]
# NginxionS: the image runs as an unprivileged user (uid 1000, the group of the services): the compose file sets the
# user of every container explicitly (the one-shot nginxions-init runs as 0:0, it chowns the volumes of the stack).
# The installers of the agent accept the unprivileged user with NGINXIONS_ALLOW_NON_ROOT.
# The scanners (Dockle CIS-DI-0001, Trivy DS-0002, KICS Missing User) read the last USER of the file.
# nosemgrep: dockerfile.security.missing-user-entrypoint.missing-user-entrypoint
USER 1000:1000

ENTRYPOINT ["/nginxions-openappsec.sh"]
