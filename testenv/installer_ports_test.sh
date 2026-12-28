#!/bin/bash
# Test only the port probe from the CLI. Never run its root-only menu.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed -n '/^is_port_in_use() {$/,/^}$/p' x-ui.sh > "$tmp/probe"
source "$tmp/probe"
ln -s "$(command -v awk)" "$tmp/awk"
for tool in ss netstat; do
    cat > "$tmp/$tool" <<'LISTEN'
#!/bin/sh
echo 'tcp 0 0 127.0.0.1:8080 0.0.0.0:* LISTEN'
echo 'tcp6 0 0 [::]:443 [::]:* LISTEN'
LISTEN
    chmod +x "$tmp/$tool"
    (
        export PATH="$tmp"
        is_port_in_use 8080
        is_port_in_use 443
        if is_port_in_use 80; then echo "$tool partial match" >&2; exit 1; fi
    )
    rm "$tmp/$tool"
done
echo 'ACME port detection passed (ss, netstat)'
