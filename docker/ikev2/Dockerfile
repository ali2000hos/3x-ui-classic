FROM ghcr.io/sagernet/sing-box:v1.14.12@sha256:6b1addb0c697cf7b8eb6ae6ff10466bf75744dd09f486ec60eb48a5386ae9bbb AS socks
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    strongswan-charon strongswan-swanctl libcharon-extra-plugins libstrongswan-extra-plugins \
    libstrongswan-standard-plugins libcharon-extauth-plugins iproute2 iptables util-linux && apt-get clean \
    && test -f /usr/lib/ipsec/plugins/libstrongswan-eap-mschapv2.so
COPY --from=socks /usr/local/bin/sing-box /usr/local/bin/
RUN sing-box version
COPY --chmod=0755 gateway.sh /gateway
ENTRYPOINT ["/gateway"]
