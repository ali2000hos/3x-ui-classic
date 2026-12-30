#!/bin/sh
# Backport XTLS/Xray-core#7797 to a copy of the exact module verified by go.sum.
set -eu
out=$1
case "$out" in /*) ;; *) out=$PWD/$out ;; esac
test ! -e "$out"
cd "$(dirname "$0")/.."
module=github.com/xtls/xray-core
test "$(go list -mod=readonly -m -f '{{.Version}}' "$module")" = v1.260327.1-0.20261222153708-cb0b20ee851d
go mod download "$module"
go mod verify
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "${XRAY_QUOTA_DIFF:-}" ]; then
    cp "$XRAY_QUOTA_DIFF" "$tmp/fix.diff"
    echo "6dddfc9a455e7f011cfa12892d0e2e06db3934eab5aa0a1b558d349bd8c71d3f  $tmp/fix.diff" | sha256sum -c -
fi
cp -R "$(go list -mod=readonly -m -f '{{.Dir}}' "$module")" "$tmp/core"
cd "$tmp/core"
chmod -R u+w .
# Keep Alpine builds offline and check both outputs against commit e57ca61cdaba4d8e88e5b93d733bbc776da05b8e.
if [ -f "$tmp/fix.diff" ]; then
    git apply "$tmp/fix.diff"
else
    sed -i '12d;95,99c\
		inbound.VlessRoute = user.Account.(*account.MemoryAccount).VR
' proxy/hysteria/server.go
    sed -i '75a\
			if user != nil {\
				a := user.Account.(*account.MemoryAccount)\
				stop := context.AfterFunc(a.Ctx, func() { conn.CloseWithError(closeErrCodeOK, "") })\
				context.AfterFunc(conn.Context(), func() { stop() })\
			}\

' transport/internet/hysteria/hub.go
fi
sha256sum -c - <<'HASHES'
5a51bd4eedcb7d3206e1409dfa337cad22669f72ee3e7106a9376a803dbf7bad  transport/internet/hysteria/hub.go
dd046a06aaf6b7efe9e79417571e5c71f928f4c693beb28777cf8f0a5d6dd32b  proxy/hysteria/server.go
HASHES
CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags "-s -w -X $module/core.build=cb0b20e+e57ca61" -o "$out" ./main
