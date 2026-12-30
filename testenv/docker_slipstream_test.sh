#!/bin/sh
# Use a locally staged release and the same SHA-256 pin as Core Manager.
set -eu
image=${1:-classic:local}
case "$(docker image inspect --format '{{.Architecture}}' "$image")" in
    arm64) cpu=arm64 ;;
    amd64) cpu=x86_64 ;;
    *) echo "Slipstream requires Linux arm64 or amd64" >&2; exit 1 ;;
esac
archive="${DNS_CORE_FIXTURES:?Set DNS_CORE_FIXTURES to the directory of verified releases}/slipstream-linux-$cpu.tar.gz"
hash=$(openssl dgst -sha256 -r <"$archive" | cut -d' ' -f1)
grep -Fq "\"$cpu\", \"$hash\"" "$(dirname "$0")/../coremgr/dnscores.go" || exit 1
docker run --pull=never --rm --network none --cap-drop ALL --entrypoint sh \
    -i -w /tmp "$image" -ec '
    tar -xzf - --strip-components=1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout key.pem -out cert.pem -nodes -days 1 -subj /CN=pair.example \
        -addext subjectAltName=DNS:pair.example
    openssl s_server -accept 127.0.0.1:8080 -cert cert.pem -key key.pem -www -quiet &
    ./slipstream-server --domain pair.example --cert cert.pem --key key.pem \
        --dns-listen-host 127.0.0.1 --dns-listen-port 15354 --target-address 127.0.0.1:8080 --reset-seed reset &
    ./slipstream-client --domain pair.example --cert cert.pem \
        --tcp-listen-host 127.0.0.1 --tcp-listen-port 9091 --resolver 127.0.0.1:15354 &
    curl -fsS --noproxy "*" --max-time 15 --retry 4 --retry-all-errors --retry-delay 1 \
        --cacert cert.pem --resolve pair.example:9091:127.0.0.1 https://pair.example:9091/ -o response
    grep -q "s_server" response
    echo "PASS: Slipstream client and server transferred $(wc -c <response) bytes over verified HTTPS"
' <"$archive"
