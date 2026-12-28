#!/bin/sh
# Verify a locally built image without publishing a single port or contacting peers.
set -eu
image=${1:-classic:local}
volume=$(docker volume create)
cid=
cleanup() {
    if [ -n "$cid" ]; then docker rm -fv "$cid" >/dev/null 2>&1 || :; fi
    docker volume rm "$volume" >/dev/null
}
trap cleanup EXIT
start_panel() {
    cid=$(docker run --pull=never -d --network none --cap-drop ALL \
        -e XUI_ENABLE_FAIL2BAN=false "$@" "$image")
    for n in $(seq 1 60); do
        if docker exec "$cid" curl -fsS -o /dev/null http://127.0.0.1:2053/ 2>/dev/null; then return; fi
        sleep 1
    done
    echo "Panel did not become ready" >&2
    exit 1
}
stop_panel() {
    docker stop -t 25 "$cid" >/dev/null
    test "$(docker inspect -f '{{.State.ExitCode}}' "$cid")" -eq 0
    docker rm -v "$cid" >/dev/null
    cid=
}
login() {
    # Use stdin so credentials stay out of process arguments.
    printf '%s' "$XUI_INIT_PASSWORD" | docker exec -i "$cid" curl -fsS \
        -H 'X-Requested-With: XMLHttpRequest' --data 'username=classic-smoke' \
        --data-urlencode password@- http://127.0.0.1:2053/login | grep -Eq '"success":[[:space:]]*true'
}
start_panel
docker logs "$cid" 2>&1 | grep -q 'WARNING: creating the default administrator account'
docker exec "$cid" sh -ec 'test -s /app/LICENSE; test -s /app/bin/LICENSE; test -s /app/bin/geoip.dat; test -s /app/bin/geosite.dat; /app/bin/xray-linux-* version | grep -F "Xray 26.12.22"'
test "$(docker exec "$cid" curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:2053/panel/api/local)" = 404
stop_panel
export XUI_INIT_USERNAME=classic-smoke
XUI_INIT_PASSWORD=$(openssl rand -hex 24)
export XUI_INIT_PASSWORD
start_panel -v "$volume:/etc/x-ui" -e XUI_INIT_USERNAME -e XUI_INIT_PASSWORD
login
stop_panel
start_panel -v "$volume:/etc/x-ui"
login
if docker logs "$cid" 2>&1 | grep -q 'WARNING: creating the default administrator account'; then exit 1; fi
stop_panel
echo "PASS: assets, initial warning, access control, custom login, restart and persistence"
