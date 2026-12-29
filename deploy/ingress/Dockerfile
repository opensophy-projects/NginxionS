# Build context: openappsec/attachment. CI targets linux/amd64.
FROM docker.io/library/golang:1.25.11-bookworm@sha256:49be5c3f5f2b766e5ba74e0bb690fea4fa03ebf5df8fe94665d42dfa727acf31 AS tools
RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake=3.25.* zlib1g-dev=1:1.2.* libbrotli-dev=1.0.* libluajit-5.1-dev=2.1.* luajit=2.1.* && \
    rm -r /var/lib/apt/lists/*
# Identical configured headers for both modules. The comparison runs both
# against the same executable from the plugins artifact.
FROM tools AS nginx-headers
WORKDIR /nginx
RUN curl -fsSL --retry 3 https://nginx.org/download/nginx-1.28.1.tar.gz -o nginx.tar.gz && \
    echo '40e7a0916d121e8905ef50f2a738b675599e42b2224a582dd938603fed15788e  nginx.tar.gz' | sha256sum -c - && \
    tar -xzf nginx.tar.gz --strip-components=1 && \
    ./configure --with-compat --prefix=/tmp/nginx --without-http_rewrite_module --without-http_gzip_module

# Context for this target only: the pinned upstream attachment archive.
FROM nginx-headers AS reference-build
COPY . /reference
# Use the platform-specific search order from configure. A filesystem walk
# can put src/os/win32 before src/os/unix on Linux.
RUN mkdir -p /baseline/lib && ln -s /nginx /baseline/nginx-src && \
    make -s -f objs/Makefile --eval='i0-includes: ; @printf "%s\n" $(filter-out -I,$(ALL_INCS))' \
        i0-includes > include_paths.mk && \
    grep -Fxq src/os/unix include_paths.mk && ! grep -Fxq src/os/win32 include_paths.mk && \
    printf '\n' > cc_flags.mk && \
    cmake -S /reference -B /baseline-build -DCMAKE_INSTALL_PREFIX=/baseline \
        -DCMAKE_SHARED_LINKER_FLAGS="-Wl,--no-as-needed -lz" && \
    cmake --build /baseline-build --target ngx_module -j2 && \
    find /baseline-build -type f -name '*.so' -exec cp {} /baseline/lib/ \; && \
    cp -L /usr/lib/x86_64-linux-gnu/libbrotli*.so.1 /baseline/lib/ && \
    test -s /baseline/lib/libngx_module.so

FROM scratch AS reference-plugins
COPY --from=reference-build /baseline/lib /lib

FROM tools AS build
# zlib-ng 2.2.5 in native (not zlib compatibility) mode.
RUN git init /z && git -C /z fetch --depth 1 https://github.com/zlib-ng/zlib-ng.git 425439062b114a0f6cf625022c41d929c7e879f9 && \
    git -C /z checkout --detach FETCH_HEAD && \
    cmake -S /z -B /zb -DZLIB_ENABLE_TESTS=OFF -DZLIBNG_ENABLE_TESTS=OFF -DCMAKE_INSTALL_PREFIX=/out && \
    cmake --build /zb --target install -j2
ENV PKG_CONFIG_PATH=/out/lib/pkgconfig LD_LIBRARY_PATH=/out/lib
COPY . /src
RUN for module in kong envoy; do \
        cmake -S /src -B "/build/$module" -DATTACHMENT_TYPE="$module" -DCMAKE_INSTALL_PREFIX=/out && \
        cmake --build "/build/$module" --target install -j2 || exit 1; \
    done
WORKDIR /src/attachments/edge
ENV CGO_ENABLED=1 CGO_LDFLAGS="-L/out/lib -Wl,-rpath-link,/out/lib"
RUN go test ./... && go vet ./... && go build -trimpath -o /out/edge . && \
    LUA_CPATH='/out/lib/lua/5.1/?.so;;' luajit -e 'assert(require("lua_attachment_wrapper").init_nano_attachment)' && \
    mkdir /runtime && cp /out/edge /lib64/ld-linux-x86-64.so.2 /runtime && \
    ldd /out/edge | awk '$3 ~ /^\// {print $3}' | xargs -r cp -L -t /runtime && \
    cp -L /usr/lib/x86_64-linux-gnu/libbrotli*.so.1 /out/lib/
# Optional export for the native NGINX, Kong and Envoy integration jobs.
FROM build AS native
COPY --from=nginx-headers /nginx /nginx
WORKDIR /nginx
RUN make -j2 && cmake -S /src -B /build/nginx -DNGINX_SOURCE_DIR=/nginx -DCMAKE_INSTALL_PREFIX=/out && \
    cmake --build /build/nginx --target install -j2
# Match the controller and Alpine NGINX ABIs. The glibc module cannot be
# loaded by musl, even when the NGINX versions match.
FROM alpine:3.24.1@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b AS musl
RUN apk add --no-cache build-base~=0.5 cmake~=4.2 pkgconf~=2.5 linux-headers~=7.0 \
    brotli-dev~=1.2 zlib-ng-dev~=2.3 openssl-dev~=3.5 pcre2-dev~=10.49 zlib-dev~=1.4
COPY . /src
WORKDIR /nginx
ARG VERSION
RUN set -eu; case "$VERSION" in \
        1.27.1) sha=bd7ba68a6ce1ea3768b771c7e2ab4955a59fb1b1ae8d554fedb6c2304104bdfc ;; \
        1.28.1) sha=40e7a0916d121e8905ef50f2a738b675599e42b2224a582dd938603fed15788e ;; \
        1.30.9) sha=ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039 ;; \
        *) exit 1 ;; esac; \
    wget -q "https://nginx.org/download/nginx-$VERSION.tar.gz" -O nginx.tar.gz; \
    echo "$sha  nginx.tar.gz" | sha256sum -c -; tar -xzf nginx.tar.gz --strip-components=1; \
    ./configure --with-compat --with-threads --with-file-aio --with-http_ssl_module \
        --with-http_realip_module --with-http_v2_module --with-http_v3_module --with-http_stub_status_module; \
    cmake -S /src -B /build -DNGINX_SOURCE_DIR=/nginx -DCMAKE_INSTALL_PREFIX=/out \
        -DCMAKE_INSTALL_RPATH=/opt/appsec/lib -DCMAKE_POLICY_VERSION_MINIMUM=3.5; \
    cmake --build /build --target install -j2; \
    cp -L /usr/lib/libbrotli*.so.1 /usr/lib/libz-ng.so.2 /usr/lib/libstdc++.so.6 /usr/lib/libgcc_s.so.1 /out/lib/
FROM scratch AS musl-plugins
COPY --from=musl /out/lib/ /

FROM scratch AS plugins
COPY --from=native /nginx/objs/nginx /nginx
COPY --from=native /out/lib /lib
COPY --from=native /usr/lib/x86_64-linux-gnu/libstdc++.so.6* /debian/

COPY --from=build /out/share/lua /share/lua
COPY --from=build /out/envoy /envoy
FROM scratch
COPY --from=build /runtime /edge
USER 65532:0
ENTRYPOINT ["/edge/ld-linux-x86-64.so.2","--library-path","/edge","/edge/edge"]
