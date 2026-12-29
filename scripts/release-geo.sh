#!/bin/sh
# The upstream daily release expired. Recover the exact pinned data from RC.2.
set -eu
checks=$1
archive=x-ui-linux-amd64.tar.gz
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl --retry 3 -fsSL "https://github.com/ali2000hos/3x-ui-classic/releases/download/c-2.9.4-rc.2/$archive" -o "$tmp/$archive"
grep "  $archive\$" "$checks" | (cd "$tmp" && sha256sum -c -)
tar -xzf "$tmp/$archive" --strip-components=2 x-ui/bin/geoip.dat x-ui/bin/geosite.dat
for file in geoip.dat geosite.dat; do
    grep "  $file\$" "$checks" | sha256sum -c -
done
