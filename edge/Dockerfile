FROM golang:1.25-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/nginxions-edge ./cmd/nginxions-edge

FROM alpine:3.24
RUN apk add --no-cache nftables ca-certificates
COPY --from=build /out/nginxions-edge /usr/local/bin/nginxions-edge
RUN mkdir -p /var/lib/nginxions/edge /run/nginxions-edge
ENTRYPOINT ["/usr/local/bin/nginxions-edge"]
