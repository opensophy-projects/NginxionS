# Build context: openappsec/attachment. CI targets linux/amd64.
FROM docker.io/library/golang:1.25.11-bookworm@sha256:49be5c3f5f2b766e5ba74e0bb690fea4fa03ebf5df8fe94665d42dfa727acf31 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake=3.25.* libbrotli-dev=1.0.* libluajit-5.1-dev=2.1.* luajit=2.1.* && \
    rm -r /var/lib/apt/lists/*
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
WORKDIR /nginx
RUN curl -fsSL --retry 3 https://nginx.org/download/nginx-1.28.1.tar.gz -o nginx.tar.gz && \
    echo '40e7a0916d121e8905ef50f2a738b675599e42b2224a582dd938603fed15788e  nginx.tar.gz' | sha256sum -c - && \
    tar -xzf nginx.tar.gz --strip-components=1 && \
    ./configure --with-compat --prefix=/tmp/nginx --without-http_rewrite_module --without-http_gzip_module && \
    make -j2 && cmake -S /src -B /build/nginx -DNGINX_SOURCE_DIR=/nginx -DCMAKE_INSTALL_PREFIX=/out && \
    cmake --build /build/nginx --target install -j2
FROM scratch AS plugins
COPY --from=native /nginx/objs/nginx /nginx
COPY --from=native /out/lib /lib
COPY --from=native /usr/lib/x86_64-linux-gnu/libstdc++.so.6* /lib/

COPY --from=build /out/share/lua /share/lua
COPY --from=build /out/envoy /envoy
FROM scratch
COPY --from=build /runtime /edge
USER 65532:0
ENTRYPOINT ["/edge/ld-linux-x86-64.so.2","--library-path","/edge","/edge/edge"]
