#!/bin/sh
# Disposable local images and verified fixtures only. Run from the repository root.
set -eu
image=${1:-classic:local}
test -d "${DNS_CORE_FIXTURES:?}"
test -d "${MASTERDNS_FIXTURES:?}"
test -f "${SING_BOX_BINARY:?}"
docker run --pull=never --rm --network none --cap-drop ALL --entrypoint python3 \
    -w /tmp -v "$PWD/testenv:/lab:ro" "$image" -u /lab/quota_ss_udp.py

net=$(docker network create --internal --subnet 11.200.0.0/24 "quota-lab-$$")
id=
cleanup() {
    if [ -n "$id" ]; then docker rm -fv "$id" >/dev/null; fi
    docker network rm "$net" >/dev/null
}
trap cleanup EXIT
run_case() {
    echo "Testing $*"
    XUI_INIT_PASSWORD=$(openssl rand -hex 18)
    export XUI_INIT_USERNAME=lab21 XUI_INIT_PASSWORD
    id=$(docker run --pull=never -d --network "$net" --ip 11.200.0.20 --cap-drop ALL \
        -e XUI_INIT_USERNAME -e XUI_INIT_PASSWORD -e XUI_ENABLE_FAIL2BAN=false \
        -v "$DNS_CORE_FIXTURES:/fixtures:ro" -v "$MASTERDNS_FIXTURES:/master:ro" \
        -v "$SING_BOX_BINARY:/s/sing-box:ro" -v "$PWD/testenv:/lab:ro" "$image")
    docker exec "$id" sh -ec '
        umask 077
        mkdir /tmp/dns-quota-lab
        cd /tmp/dns-quota-lab
        script=$1
        shift
        exec python3 -u "/lab/$script" "$@"
    ' sh "$@"
    docker rm -fv "$id" >/dev/null
    id=
}
run_case dns_quota_test.py
run_case quota_udp.py
run_case quota_ss_panel.py
for protocol in hysteria masque; do
    run_case quota_quic.py "$protocol" tcp
    run_case quota_quic.py "$protocol" udp
done
run_case quota_tuic.py
if [ "${TEST_QUOTA_BUILD:-0}" = 1 ]; then
    run_case quota_build.py
    run_case quota_quic.py hysteria tcp quota
    run_case quota_quic.py hysteria udp quota
fi
