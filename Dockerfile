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

COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -p 3 -mod=readonly -ldflags "-w -s" -o build/x-ui .

# ========================================================
# Stage: Final Image of 3x-ui
# ========================================================
FROM alpine:3.25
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
