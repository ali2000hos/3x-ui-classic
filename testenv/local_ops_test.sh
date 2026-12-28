#!/bin/sh
# Use a fresh, isolated Alpine container. No host configuration mounts.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
docker run --rm -v "$PWD":/src:ro -v "$tmp":/out -v xui-gomod:/go/pkg/mod -v xui-gocache:/root/.cache/go-build -w /src golang:1.27 sh -ec '
 CGO_ENABLED=0 go test -p 2 -c ./localops -o /out/local.test
 CGO_ENABLED=0 go test -p 2 -c ./coremgr -o /out/core.test'
if [ -z "${XUI_TEST_IMAGE:-}" ]; then
docker build -q -t xui-local-offline - <<'EOF'
FROM alpine:3.22
RUN apk add --no-cache nginx tor openssl python3
EOF
fi
docker run --rm --network none -v "$tmp":/tests:ro "${XUI_TEST_IMAGE:-xui-local-offline}" sh -ec '
 for domain in local.example.org second.example.org; do
  dir=/etc/letsencrypt/live/$domain
  mkdir -p "$dir"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=$domain -addext "subjectAltName=DNS:$domain" -keyout "$dir/privkey.pem" -out "$dir/fullchain.pem" 2>/dev/null
 done
 mkdir -p /run/nginx
 nginx
 python3 -m http.server 2053 --bind 127.0.0.1 >/dev/null 2>&1 &
 XUI_TOR_OFFLINE_TEST=1 /tests/core.test -test.run TestSystemTor -test.v
 sleep 1
 XUI_MANAGE_NGINX=true XUI_NGINX_OFFLINE_TEST=1 /tests/local.test -test.v'
