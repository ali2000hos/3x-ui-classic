#!/bin/sh
# Builds a release package: x-ui-linux-ARCH.tar.gz and its .sha256, as install.sh takes it.
#   scripts/package.sh                          build for this Docker host, into dist/
#   scripts/package.sh ARCH BINARY BINDIR OUT   package an already built panel (release.yml)
set -eu
cd "$(dirname "$0")/.."

if [ $# -eq 0 ]; then
    arch=$(docker version -f '{{.Server.Arch}}')
    docker build --target builder --build-arg TARGETARCH="$arch" -t x-ui-builder .
    out=$PWD/dist
    mkdir -p "$out"
    # the image holds the panel and, from DockerInit.sh, Xray and the geo files; link it statically
    # so that one package runs on glibc and musl systems
    docker run --rm -v "$out":/out x-ui-builder sh -c '
        hash=$(sha256sum "build/bin/xray-quota-$1") &&
        go build -ldflags "-w -s -linkmode external -extldflags -static -X github.com/mhsanaei/3x-ui/v2/xray.QuotaSHA256=${hash%% *}" -o /tmp/x-ui . &&
        sh scripts/package.sh "$1" /tmp/x-ui build/bin /out' sh "$arch"
    echo "Built $out/x-ui-linux-$arch.tar.gz"
    exit 0
fi

[ $# -eq 4 ] || { echo "usage: $0 [ARCH BINARY BINDIR OUT]" >&2; exit 1; }
arch=$1 binary=$2 bindir=$3 out=$(mkdir -p "$4" && cd "$4" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

mkdir "$stage/x-ui" "$stage/x-ui/bin"
cp "$binary" "$stage/x-ui/x-ui"
cp LICENSE "$stage/x-ui/LICENSE"
cp x-ui.sh install.sh update.sh x-ui.rc x-ui.service.debian x-ui.service.arch x-ui.service.rhel x-ui.sandbox.conf "$stage/x-ui/"
# A running panel also writes config.json and private material to bin/.
# Package only release files, never a copy of the running configuration.
core="$bindir/xray-linux-$arch"
if [ ! -f "$core" ]; then
    set -- "$bindir"/xray-linux-*
    [ "$#" -eq 1 ] && [ -f "$1" ] || { echo "Missing or ambiguous Xray binary" >&2; exit 1; }
    core=$1
fi
cp "$core" "$stage/x-ui/bin/xray-linux-$arch"
case "$arch" in armv5|armv6|armv7) goarch=arm ;; *) goarch=$arch ;; esac
quota="$bindir/xray-quota-$goarch"
if [ -f "$quota" ]; then
    cp "$quota" "$stage/x-ui/bin/"
    chmod +x "$stage/x-ui/bin/xray-quota-$goarch"
fi
for file in "$bindir"/LICENSE "$bindir"/README.md "$bindir"/geoip.dat "$bindir"/geosite.dat; do
    if [ -f "$file" ]; then cp "$file" "$stage/x-ui/bin/"; fi
done
chmod +x "$stage/x-ui/x-ui" "$stage"/x-ui/*.sh "$stage/x-ui/bin/xray-linux-$arch"
tar -czf "$out/x-ui-linux-$arch.tar.gz" -C "$stage" x-ui
cd "$out"
sha256sum "x-ui-linux-$arch.tar.gz" > "x-ui-linux-$arch.tar.gz.sha256"
