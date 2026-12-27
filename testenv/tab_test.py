#!/usr/bin/env python3
"""Traffic check for a tunnel built by hand in the panel's Reverse tab.

    python3 testenv/tab_test.py prepare   # fresh lab: A gets a TLS inbound with one user
    (in the browser: add a portal on A, copy its link, add a bridge on B1 with it, Save, restart Xray)
    python3 testenv/tab_test.py check     # sends traffic; a TLS bridge first gets the lab certificate pin

A portal on the "enc" inbound (port 8443) gives a link that needs no patching at all.
"""
import json, subprocess, sys, time

exec(open(__file__.rsplit("/", 1)[0] + "/tunnel_test.py").read().replace("\nmain()\n", "\n"))
USER = "11111111-2222-3333-4444-555555555555"


def pin_of(cert):
    return sh("a", "printf '%s\\n' " + " ".join(f"'{line}'" for line in cert["certificate"]) +
              " | sed /CERT/d | base64 -d | sha256sum | cut -d' ' -f1")


def prepare():
    subprocess.run(COMPOSE + ["up", "-d", "--force-recreate", "-V", "a", "b1", "target"], check=True, capture_output=True)
    time.sleep(12)
    a = Panel(2101)
    cert = json.loads(sh("a", "$(ls /app/bin/xray-linux-*) tls cert -ca -domain=a.test -json=true"))
    a.call("/panel/api/inbounds/add", {
        "up": 0, "down": 0, "total": 0, "remark": "in", "enable": "true", "expiryTime": 0, "listen": "", "port": 443,
        "protocol": "vless", "sniffing": '{"enabled":false}',
        "settings": json.dumps({"decryption": "none", "clients": [{"id": USER, "email": "user1", "enable": True, "subId": "u"}]}),
        "streamSettings": json.dumps({"network": "tcp", "security": "tls", "tcpSettings": {},
                                      "tlsSettings": {"serverName": "a.test", "certificates": [cert]}})})
    # a second inbound whose share link carries everything a bridge needs, with no certificate
    enc = a.call("/panel/api/server/getNewVlessEnc")["auths"][0]
    a.call("/panel/api/inbounds/add", {
        "up": 0, "down": 0, "total": 0, "remark": "enc", "enable": "true", "expiryTime": 0, "listen": "", "port": 8443,
        "protocol": "vless", "sniffing": '{"enabled":false}',
        "settings": json.dumps({"decryption": enc["decryption"], "encryption": enc["encryption"], "clients": []}),
        "streamSettings": json.dumps({"network": "tcp", "security": "none", "tcpSettings": {},
                                      "externalProxy": [{"forceTls": "same", "dest": A, "port": 8443, "remark": ""}]})})
    print("A is ready")


def check_tab():
    a, b = Panel(2101), Panel(2102)
    inbound = a.call("/panel/api/inbounds/list")[0]
    pin = pin_of(json.loads(inbound["streamSettings"])["tlsSettings"]["certificates"][0])
    # lab artefact: a share link carries neither this address nor the self-signed certificate's pin
    template = b.template()
    bridge = next(o for o in template["outbounds"] if o.get("settings", {}).get("reverse"))
    if bridge["streamSettings"]["security"] == "tls":
        bridge["settings"]["address"] = A
        bridge["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] = pin
        b.save_template(template)
    else:
        print("bridge taken as the tab saved it")
    user_client(1081, USER, pin)
    time.sleep(8)
    got = get(1081)
    check("user leaves through B", got == B, got)
    got = udp(1081)
    check("UDP leaves through B", got == B, got)
    got = get(1081, "http://localhost:2053/")
    check("private address on B is blocked", got == "FAILED", got[:60])
    subprocess.run(COMPOSE + ["stop", "b1"], capture_output=True)
    time.sleep(3)
    got = get(1081)
    check("B down: request fails, A's address is never used", got == "FAILED", got)
    subprocess.run(COMPOSE + ["start", "b1"], capture_output=True)
    time.sleep(12)
    print(f"{len(failed)} failed")


{"prepare": prepare, "check": check_tab}[sys.argv[1]]()
