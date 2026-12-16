ARG IMAGE_PROXY=

FROM ${IMAGE_PROXY}golang:1.27.4 AS builder

WORKDIR /src
COPY . .
RUN version="$(git describe --tags --exact-match 2>/dev/null || echo dev)" \
    && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${version}" -o /out/mockpass ./cmd/mockpass

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chmod=755 /out/mockpass /mockpass

USER 10001:10001
EXPOSE 5156
ENTRYPOINT ["/mockpass"]
