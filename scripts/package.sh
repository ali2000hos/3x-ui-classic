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
        go build -ldflags "-w -s -linkmode external -extldflags -static" -o /tmp/x-ui main.go &&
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
cp x-ui.sh install.sh update.sh x-ui.rc x-ui.service.debian x-ui.service.arch x-ui.service.rhel x-ui.sandbox.conf "$stage/x-ui/"
cp -R "$bindir/." "$stage/x-ui/bin/"
# install.sh expects the core under the package's architecture name
for core in "$stage"/x-ui/bin/xray-linux-*; do
    [ "$core" = "$stage/x-ui/bin/xray-linux-$arch" ] || mv "$core" "$stage/x-ui/bin/xray-linux-$arch"
done
chmod +x "$stage/x-ui/x-ui" "$stage"/x-ui/*.sh "$stage/x-ui/bin/xray-linux-$arch"
tar -czf "$out/x-ui-linux-$arch.tar.gz" -C "$stage" x-ui
cd "$out"
sha256sum "x-ui-linux-$arch.tar.gz" > "x-ui-linux-$arch.tar.gz.sha256"
