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
        echo "Unsupported target architecture: $1" >&2
        exit 1
        ;;
esac
root=$(pwd)
# every download is pinned: a changed or truncated file fails the build
fetch_verified() {
    file=${1##*/}
    if [ -f "/classic-assets/$file" ]; then
        cp "/classic-assets/$file" "$file"
    else
        curl --retry 3 --connect-timeout 20 --max-time 300 -fsSL -o "$file" "$1"
    fi
    awk -v file="$file" '$2 == file { print; found++ } END { if (found != 1) exit 1 }' "$root/scripts/downloads.sha256" > .download-check
    sha256sum -c .download-check
    rm .download-check
}
mkdir -p build/bin
cd build/bin
fetch_verified "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-${ARCH}.zip"
unzip "Xray-linux-${ARCH}.zip"
rm -f "Xray-linux-${ARCH}.zip" geoip.dat geosite.dat
mv xray "xray-linux-${FNAME}"
if [ -f /classic-assets/geoip.dat ] && [ -f /classic-assets/geosite.dat ]; then
    fetch_verified geoip.dat
    fetch_verified geosite.dat
else
    sh "$root/scripts/release-geo.sh" "$root/scripts/downloads.sha256"
fi
cd ../../
