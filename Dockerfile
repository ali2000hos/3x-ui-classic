# Optional read-only BuildKit contexts. Empty stages use the normal network build.
FROM scratch AS classic-go
FROM scratch AS classic-assets

# ========================================================
# Stage: Builder
# ========================================================
FROM golang:1.27-alpine AS builder
WORKDIR /app
ARG TARGETARCH
ARG TARGETVARIANT

RUN apk --no-cache --update add \
  build-base \
  gcc \
  curl \
  unzip

ENV CGO_ENABLED=1
ENV CGO_CFLAGS="-D_LARGEFILE64_SOURCE"
COPY go.mod go.sum ./
RUN --mount=from=classic-go,target=/classic-go \
    if [ -d /classic-go/github.com ]; then export GOPROXY=file:///classic-go; fi && \
    go mod download && go mod verify

COPY DockerInit.sh ./
COPY scripts/downloads.sha256 scripts/release-geo.sh scripts/
RUN --mount=from=classic-assets,target=/classic-assets \
    ./DockerInit.sh "$TARGETARCH$TARGETVARIANT"

COPY scripts/build-quota-xray.sh scripts/
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=from=classic-go,target=/classic-go \
    if [ -d /classic-go/github.com ]; then export GOPROXY=file:///classic-go; fi && \
    sh scripts/build-quota-xray.sh "build/bin/xray-quota-$TARGETARCH"

COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build \
    hash=$(sha256sum "build/bin/xray-quota-$TARGETARCH") && \
    go build -p 3 -mod=readonly -ldflags "-w -s -X github.com/mhsanaei/3x-ui/v2/xray.QuotaSHA256=${hash%% *}" -o build/x-ui .

# ========================================================
# Stage: Final Image of 3x-ui
# ========================================================
FROM alpine:3.25 AS runtime-arm
ENV TZ=Asia/Tehran
WORKDIR /app

RUN apk add --no-cache --update \
  ca-certificates \
  tzdata \
  fail2ban \
  iptables \
  bash \
  curl \
  openssl

COPY --from=builder /app/build/ /app/
COPY --from=builder /app/LICENSE /app/LICENSE
COPY --from=builder /app/DockerEntrypoint.sh /app/
COPY --from=builder /app/x-ui.sh /usr/bin/x-ui


# Configure fail2ban
RUN rm -f /etc/fail2ban/jail.d/alpine-ssh.conf \
  && cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local \
  && sed -i "s/^\[ssh\]$/&\nenabled = false/" /etc/fail2ban/jail.local \
  && sed -i "s/^\[sshd\]$/&\nenabled = false/" /etc/fail2ban/jail.local \
  && sed -i "s/#allowipv6 = auto/allowipv6 = auto/g" /etc/fail2ban/fail2ban.conf

RUN chmod +x \
  /app/DockerEntrypoint.sh \
  /app/x-ui \
  /usr/bin/x-ui

ENV XUI_ENABLE_FAIL2BAN="true"
EXPOSE 2053
VOLUME [ "/etc/x-ui" ]
CMD [ "./x-ui" ]
ENTRYPOINT [ "/app/DockerEntrypoint.sh" ]

# Slipstream's pinned GNU binaries need __res_init, missing in gcompat.
# Keep Debian libraries off the musl search path and out of 32-bit images.
FROM debian:trixie-slim AS slipstream-libs
RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
      arm64) loader=/lib/ld-linux-aarch64.so.1 ;; \
      amd64) loader=/lib64/ld-linux-x86-64.so.2 ;; \
    esac; \
    mkdir /runtime; \
    cp -L --parents "$loader" /runtime; \
    for lib in libc.so.6 libgcc_s.so.1 libssl.so.3 libcrypto.so.3 libz.so.1 libzstd.so.1; do \
      cp -L --parents /lib/*-linux-gnu/"$lib" /runtime; \
    done; \
    for pkg in libc6 libgcc-s1 libssl3t64 zlib1g libzstd1; do \
      cp -L --parents /usr/share/doc/"$pkg"/copyright /runtime; \
    done

FROM runtime-arm AS runtime-386
FROM runtime-arm AS runtime-amd64
COPY --from=slipstream-libs /runtime/ /
FROM runtime-amd64 AS runtime-arm64
FROM runtime-${TARGETARCH}
