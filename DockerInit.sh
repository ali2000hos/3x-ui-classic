#!/bin/sh
# a failed download must fail the build, not produce an image without the core
set -e
case $1 in
    amd64)
        ARCH="64"
        FNAME="amd64"
        ;;
    i386 | 386)
        ARCH="32"
        FNAME="386"
        ;;
    armv8 | arm64 | aarch64 | arm64v8)
        ARCH="arm64-v8a"
        FNAME="arm64"
        ;;
    armv7 | arm | arm32)
        ARCH="arm32-v7a"
        FNAME="arm"
        ;;
    armv6)
        ARCH="arm32-v6"
        FNAME="arm"
        ;;
    *)
        ARCH="64"
        FNAME="amd64"
        ;;
esac
root=$(pwd)
# every download is pinned: a changed or truncated file fails the build
check() { grep "  $1\$" "$root/scripts/downloads.sha256" | sha256sum -c -; }
geo=https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612281612
mkdir -p build/bin
cd build/bin
curl -sfLRO "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-${ARCH}.zip"
check "Xray-linux-${ARCH}.zip"
unzip "Xray-linux-${ARCH}.zip"
rm -f "Xray-linux-${ARCH}.zip" geoip.dat geosite.dat
mv xray "xray-linux-${FNAME}"
curl -sfLRO "$geo/geoip.dat"
curl -sfLRO "$geo/geosite.dat"
check geoip.dat
check geosite.dat
cd ../../
