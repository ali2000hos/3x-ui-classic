#!/bin/sh
# Use a Debian trixie builder matching all public WSNet installations.
set -eu
export LC_ALL=C
[ "$#" -eq 5 ] || { echo "usage: $0 first-libexec-dir second-libexec-dir third-libexec-dir fourth-libexec-dir output.tar.gz" >&2; exit 2; }
[ ! -e "$5" ] || { echo "output already exists" >&2; exit 1; }
: "${WSNET_SOURCE:?point to the pinned public WSNet source}"
: "${VCPKG_SHARE:?point to the matching vcpkg_installed/TRIPLET/share}"
case "$(uname -m)" in
  aarch64) abi=aarch64; loader=ld-linux-aarch64.so.1 ;;
  x86_64) abi=x86_64; loader=ld-linux-x86-64.so.2 ;;
  *) echo "unsupported architecture" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
stage="$tmp/bundle"
mkdir "$stage"
install -m 700 "$1/windscribe-login" "$stage/core-1"
install -m 700 "$2/windscribe-login" "$stage/core-2"
install -m 700 "$3/windscribe-login" "$stage/core-3"
install -m 700 "$4/windscribe-login" "$stage/core-4"
for library in libwsnet.so libcrypto.so.4 libssl.so.4; do
  cmp "$4/$library" "$2/$library"
  cmp "$3/$library" "$2/$library"
  cmp "$1/$library" "$2/$library"
  install -m 700 "$2/$library" "$stage/"
done
for library in "$loader" libc.so.6 libgcc_s.so.1 libm.so.6 libstdc++.so.6; do
  install -m 700 "/lib/$abi-linux-gnu/$library" "$stage/"
done
for helper in core-1 core-2 core-3 core-4; do
  "$stage/$loader" --inhibit-cache --library-path "$stage" --list "$stage/$helper" > "$tmp/deps"
  if grep ' => ' "$tmp/deps" | grep -vF " => $stage/"; then exit 1; fi
done
{
  # Preserve the shared notice hash for revisions 1 and 2. Revisions 3 and 4 use identical dependencies.
  echo "3X-UI Classic Windscribe login helper revisions 1 and 2"
  echo "WSNet 1.5.51 https://github.com/Windscribe/wsnet/tree/658beeac643d2da6c21e033ce804cf50207ba1ff"
  echo "The SDK contains static dependencies. This list also covers build-time dependencies."
  dpkg-query -W libc6 libgcc-s1 libstdc++6
  cat "$WSNET_SOURCE/LICENSE"
  for file in "$VCPKG_SHARE"/*/copyright; do
    printf '\n\n%s\n' "$(basename "$(dirname "$file")")"
    cat "$file"
  done
  for file in /usr/share/doc/libc6/copyright /usr/share/doc/libgcc-s1/copyright /usr/share/common-licenses/GPL-3 /usr/share/common-licenses/LGPL-2.1 /usr/share/common-licenses/LGPL-3; do
    printf '\n\n%s\n' "$file"
    cat "$file"
  done
} > "$stage/NOTICE.txt"
chmod 600 "$stage/NOTICE.txt"
tar --sort=name --format=gnu --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$stage" -cf "$tmp/archive.tar" NOTICE.txt core-1 core-2 core-3 core-4 "$loader" libc.so.6 libcrypto.so.4 libgcc_s.so.1 libm.so.6 libssl.so.4 libstdc++.so.6 libwsnet.so
gzip -n -9 "$tmp/archive.tar"
mv "$tmp/archive.tar.gz" "$5"
sha256sum "$5"
