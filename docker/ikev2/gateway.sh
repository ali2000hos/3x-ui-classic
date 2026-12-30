#!/bin/sh
set -eu
umask 077
export LC_ALL=C
die() { echo "$1" >&2; exit 1; }
installed() {
    swanctl --list-sas --child vpn 2>/dev/null | grep -q 'INSTALLED, TUNNEL' &&
        ip xfrm policy | grep -q 'dst 0.0.0.0/0'
}
if [ "${1:-}" = health ]; then
    installed && ss -Hlnt 'sport = :1080' | grep -q LISTEN || exit 1
    exit 0
fi

# Refuse execution outside a dedicated bridge namespace.
[ -f /.dockerenv ] && [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = 1 ] &&
    ip -o link show eth0 | grep -q 'eth0@if' || die 'A dedicated IPv4 Docker bridge is required'
iptables -P OUTPUT DROP
ipv4() {
    case "$1" in ''|*[!0-9.]*) return 1;; esac
    printf '%s\n' "$1" | awk -F. 'NF!=4 {exit 1} {for(i=1;i<=4;i++) if($i !~ /^[0-9]+$/ || $i>255 || (length($i)>1 && $i~/^0/))exit 1; if ($1==0 || $1==127 || $1>=224)exit 1}'
}
ipv4 "$IKEV2_SERVER" && ipv4 "$IKEV2_DNS" || die 'Expected IPv4 peer and resolver'
case "$IKEV2_ID" in ''|*[!A-Za-z0-9.-]*) die 'Expected a certificate DNS name';; esac
for f in /keys/ca.pem /keys/eap-user /keys/eap-password /keys/socks-user /keys/socks-password; do
    [ -r "$f" ] && [ -s "$f" ] && [ -f "$f" ] && [ ! -L "$f" ] || die 'Missing gateway input'
    if [ "$f" != /keys/ca.pem ]; then
        [ "$(stat -c '%s' "$f")" -le 256 ] && awk 'NR!=1 || !/^[ -~]+$/ || length>255 {exit 1}' "$f" || die 'Expected single-line credentials'
    fi
done
user=$(cat /keys/eap-user)
case "$user" in *[!A-Za-z0-9._@+-]*) die 'Unsupported EAP identity';; esac
login=$(cat /keys/socks-user)
password=$(cat /keys/socks-password)
case "$login$password" in *[!A-Za-z0-9._-]*) die 'Use URL-safe SOCKS credentials';; esac
[ "${#password}" -ge 16 ] || die 'Use a random SOCKS password of at least 16 characters'

# Only IKE, ESP, replies to inbound TCP connections and XFRM-covered traffic.
iptables -A OUTPUT -p udp -d "$IKEV2_SERVER" --sport 500 --dport 500 -j ACCEPT
iptables -A OUTPUT -p udp -d "$IKEV2_SERVER" --sport 4500 --dport 4500 -j ACCEPT
iptables -A OUTPUT -p esp -d "$IKEV2_SERVER" -j ACCEPT
iptables -A OUTPUT -p tcp --sport 1080 -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j ACCEPT
iptables -A OUTPUT -m policy --dir out --pol ipsec --mode tunnel --tunnel-dst "$IKEV2_SERVER" -j ACCEPT
iptables -P FORWARD DROP
iptables -A INPUT -m policy --dir in --pol ipsec -m conntrack --ctstate NEW -j DROP

cat >/run/swanctl.conf <<EOF
connections {
  gateway {
    version = 2
    remote_addrs = $IKEV2_SERVER
    vips = 0.0.0.0
    mobike = no
    encap = yes
    dpd_delay = 20s
    local {
      auth = eap-mschapv2
      eap_id = "$user"
    }
    remote {
      auth = pubkey
      id = @$IKEV2_ID
      cacerts = /keys/ca.pem
    }
    children {
      vpn {
        remote_ts = 0.0.0.0/0
      }
    }
  }
}
secrets {
  eap-user {
    id = "$user"
    secret = 0x$(tr -d '\n' </keys/eap-password | od -An -v -tx1 | tr -d ' \n')
  }
}
EOF

/usr/lib/ipsec/charon >/dev/null 2>&1 &
daemon=$!
trap 'kill "$daemon" 2>/dev/null || true' EXIT
trap 'exit 1' TERM INT
for n in $(seq 1 50); do
    [ ! -S /run/charon.vici ] || break
    sleep .1
done
swanctl --load-all --file /run/swanctl.conf >/dev/null 2>&1 || die 'IKEv2 configuration rejected'
unlink /run/swanctl.conf
timeout 35 swanctl --initiate --child vpn >/dev/null 2>&1 && installed || die 'IKEv2 negotiation failed'
vip=$(ip -4 route get "$IKEV2_DNS" | awk '{for(i=1;i<NF;i++)if($i=="src")print $(i+1)}')
ipv4 "$vip" && ip xfrm policy | grep -Fq "src $vip/32 dst 0.0.0.0/0" || die 'No full-tunnel IPv4 policy'
echo 'IKEv2 tunnel established'
setpriv --reuid=65534 --regid=65534 --clear-groups sing-box run -c stdin <<EOF &
{
  "log":{"disabled":true},
  "dns":{"servers":[{"type":"udp","tag":"vpn-dns","server":"$IKEV2_DNS","inet4_bind_address":"$vip"}],"strategy":"ipv4_only"},
  "inbounds":[{"type":"socks","listen":"0.0.0.0","listen_port":1080,"users":[{"username":"$login","password":"$password"}]}],
  "outbounds":[{"type":"direct","tag":"vpn","inet4_bind_address":"$vip"}],
  "route":{"default_domain_resolver":"vpn-dns","rules":[{"network":"udp","action":"reject"},{"ip_version":6,"action":"reject"}],"final":"vpn"}
}
EOF
proxy=$!
unset login password user
while [ -d "/proc/$proxy" ] && installed; do sleep 5; done
die 'Tunnel or gateway stopped'
