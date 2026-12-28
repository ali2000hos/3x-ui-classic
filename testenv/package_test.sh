#!/bin/sh
# Use a fake panel and two architectures so this can run without Docker or root.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
for file in config.json private.key geoip.dat LICENSE xray-linux-amd64 xray-linux-arm64; do
    echo "$file" > "$tmp/bin/$file"
done
sh scripts/package.sh arm64 /bin/true "$tmp/bin" "$tmp/pkg"
cd "$tmp/pkg"
sha256sum -c x-ui-linux-arm64.tar.gz.sha256
tar -xzf x-ui-linux-arm64.tar.gz
test "$(cat x-ui/bin/xray-linux-arm64)" = xray-linux-arm64
test -x x-ui/bin/xray-linux-arm64
test -f x-ui/bin/geoip.dat
test -f x-ui/bin/LICENSE
test ! -e x-ui/bin/config.json
test ! -e x-ui/bin/private.key
test ! -e x-ui/bin/xray-linux-amd64
