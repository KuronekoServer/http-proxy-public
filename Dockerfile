# syntax=docker/dockerfile:1
ARG GO_VERSION=1.26.12
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN mkdir -p /out/state && \
    CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -trimpath \
      -ldflags "-s -w -X github.com/KuronekoServer/http-proxy-public/internal/version.Version=$VERSION" \
      -o /out/kproxy ./cmd/kproxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/kproxy /usr/local/bin/kproxy
COPY --from=build --chown=65532:65532 /out/state/ /var/lib/kproxy/
COPY LICENSE NOTICE /usr/share/doc/kproxy/
USER 65532:65532
WORKDIR /var/lib/kproxy
EXPOSE 8080/tcp 8443/tcp 8443/udp 1080/tcp 1081/tcp
ENTRYPOINT ["/usr/local/bin/kproxy"]
CMD ["serve", "-config", "/etc/kproxy/config.yaml"]
