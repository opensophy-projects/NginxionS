# Test-only upstream for the proxy hosts of the stack tests.
#
# traefik/whoami is built from scratch (no shell, no wget): a compose healthcheck has nothing to run in it. This image
# carries the same whoami binary on Alpine, so the healthcheck can ask the service over HTTP. It is never published;
# the CI job "images" builds it together with nginxions and nginxions-openappsec, and the test overlays use the tag.
#
# NginxionS: the source image is pinned by digest (OpenSSF Scorecard, PinnedDependenciesID): a moved tag cannot change
# the binary of the test upstream. Renovate updates the line.
FROM docker.io/traefik/whoami:v1.12.0@sha256:c4717a8d1f0134a7444e24f881160e033991f23027c6c5a9a3f8fd22e70d1d44 AS whoami

FROM docker.io/library/alpine:3.24.1@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b
# /usr/local/bin, not /usr/bin: Alpine ships /usr/bin/whoami as a busybox applet symlink, and COPY to that path would
# overwrite /bin/busybox.
COPY --from=whoami /whoami /usr/local/bin/whoami

HEALTHCHECK --interval=5s --timeout=3s --start-period=2s --retries=12 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:80/"]

# The overlays set net.ipv4.ip_unprivileged_port_start=0: nobody may bind 80.
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/whoami"]
