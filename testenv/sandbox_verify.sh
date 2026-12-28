#!/bin/bash
# Offline unit validation. No systemd daemon or mounted host filesystem required.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/x-ui.service.d"
for os in debian arch rhel; do
    unit="x-ui.service.$os"
    dir=$(sed -n 's#^WorkingDirectory=\(.*\)/$#\1#p' "$unit")
    sed "s#/usr/local/x-ui#$dir#g" x-ui.sandbox.conf > "$tmp/x-ui.service.d/10-xui-sandbox.conf"
    # The release binary is absent from the test image. Stub only ExecStart.
    sed 's#^ExecStart=.*#ExecStart=/bin/true#' "$unit" > "$tmp/x-ui.service"
    grep -Fq -- "-$dir " "$tmp/x-ui.service.d/10-xui-sandbox.conf"
    SYSTEMD_UNIT_PATH="$tmp:" systemd-analyze verify "$tmp/x-ui.service"
done
grep -qx 'ProtectHome=read-only' x-ui.sandbox.conf
grep -qx 'NoNewPrivileges=yes' x-ui.sandbox.conf
grep -Eq '^RestrictAddressFamilies=.*AF_UNIX' x-ui.sandbox.conf
grep -Eq '^ReadWritePaths=.*-/var/log/x-ui' x-ui.sandbox.conf
