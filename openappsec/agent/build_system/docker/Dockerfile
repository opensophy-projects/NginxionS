# kics-scan ignore
FROM alpine

ENV OPENAPPSEC_NANO_AGENT=TRUE

RUN apk add --no-cache -u busybox
RUN apk add --no-cache -u zlib
RUN apk add --no-cache -u brotli brotli-dev
RUN apk add --no-cache bash
RUN apk add --no-cache libstdc++
RUN apk add --no-cache boost
RUN apk add --no-cache icu-libs
RUN apk add --no-cache curl
RUN apk add --no-cache libunwind
RUN apk add --no-cache gdb
RUN apk add --no-cache libxml2
RUN apk add --no-cache pcre2
RUN apk add --no-cache ca-certificates
RUN apk add --update coreutils


COPY self_managed_openappsec_manifest.json /tmp/self_managed_openappsec_manifest.json

COPY install*.sh /nano-service-installers/
COPY entry.sh /entry.sh

RUN chmod +x entry.sh /nano-service-installers/*
RUN ln -s entry.sh cp-nano-agent

# Upstream reference image (not used by NginxionS: deploy/openappsec/Dockerfile runs the agent as uid 1000). Its
# installer writes to /etc/cp as root, so there is no USER transition here.
# nosemgrep: dockerfile.security.missing-user.missing-user
CMD [ "/cp-nano-agent" ]
