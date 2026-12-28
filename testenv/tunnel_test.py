#!/usr/bin/env python3
"""Builds a VLESS reverse tunnel A <- B1 through the panel API and checks it with traffic.

    docker compose -f testenv/docker-compose.yml build a
    python3 testenv/tunnel_test.py
"""
import http.client, http.cookiejar, json, subprocess, threading, time, urllib.parse, urllib.request, uuid

COMPOSE = ["docker", "compose", "-f", __file__.rsplit("/", 1)[0] + "/docker-compose.yml"]
A, B, B2 = "11.200.0.10", "11.200.0.11", "11.200.0.12"
TUNNEL, USER = str(uuid.uuid4()), str(uuid.uuid4())
failed = []


def sh(service, script):
    return subprocess.run(COMPOSE + ["exec", "-T", service, "sh", "-c", script], capture_output=True, text=True).stdout.strip()


class Panel:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        # Compose can publish the port before the panel accepts requests.
        # Probe only the login page, never retry a rejected password.
        deadline = time.monotonic() + 120
        while True:
            try:
                with self.op.open(self.base + "/", timeout=5) as response:
                    response.read(1)
                break
            except (OSError, http.client.HTTPException):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(2)
        self.call("/login", {"username": "admin", "password": "admin"})

    def call(self, path, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        request = urllib.request.Request(self.base + path, body, {"X-Requested-With": "XMLHttpRequest"})
        reply = json.load(self.op.open(request, timeout=90))
        if not reply["success"] and "testOutbound" not in path:
            raise RuntimeError(path + ": " + reply["msg"])
        return reply.get("obj")

    def template(self):
        return json.loads(self.call("/panel/xray/", {}))["xraySetting"]

    def save_template(self, template):
        self.call("/panel/xray/update", {"xraySetting": json.dumps(template), "outboundTestUrl": "http://11.200.0.20/slow"})
        self.restart()

    def restart(self):
        self.call("/panel/api/server/restartXrayService", {})
        time.sleep(5)


def check(name, ok, got):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {got!r}"))
    if not ok:
        failed.append(name)


def user_client(port, client_id, pin):
    """Starts a plain VLESS client in the target container, SOCKS on the given port."""
    config = {"log": {"loglevel": "warning"},
              "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}}],
              "outbounds": [{"protocol": "vless", "settings": {"address": A, "port": 443, "id": client_id, "encryption": "none"},
                             "streamSettings": {"network": "tcp", "security": "tls",
                                                "tlsSettings": {"serverName": "a.test", "pinnedPeerCertSha256": pin}}}]}
    sh("target", f"cat > /tmp/c{port}.json <<'X'\n{json.dumps(config)}\nX\n"
                 f"nohup $(ls /app/bin/xray-linux-*) run -c /tmp/c{port}.json >/tmp/c{port}.log 2>&1 &")


def get(port, url="http://11.200.0.20/"):
    return sh("target", f"curl -s -m 8 -x socks5h://127.0.0.1:{port} {url} || echo FAILED")


def udp(port):
    return sh("target", f"timeout 12 python3 /lab/udp_probe.py {port} 2>/dev/null || echo FAILED")


def tunnel_state(stage):
    """What has to stay true after every change on A."""
    time.sleep(8)  # the bridge redials every 2 s
    got = get(1081)
    check(f"{stage}: user leaves through B", got == B, got)
    got = get(1082)
    check(f"{stage}: tunnel UUID is not a normal login", got == "FAILED", got)


def main():
    # fresh containers: empty panels, no client left over from an earlier run
    subprocess.run(COMPOSE + ["up", "-d", "--force-recreate", "-V", "a", "b1", "b2", "target"], check=True, capture_output=True)
    time.sleep(12)
    a, b = Panel(2101), Panel(2102)
    cert = sh("a", "$(ls /app/bin/xray-linux-*) tls cert -ca -domain=a.test -json=true").strip()
    cert = json.loads(cert)
    pin = sh("a", "printf '%s\\n' " + " ".join(f"'{line}'" for line in cert["certificate"]) +
             " | sed /CERT/d | base64 -d | sha256sum | cut -d' ' -f1")

    tunnel = {"id": TUNNEL, "email": "tunnel-b1", "enable": True, "subId": "t", "reverse": {"tag": "portal-b"}}
    fields = {"up": 0, "down": 0, "total": 0, "remark": "in", "enable": "true", "expiryTime": 0, "listen": "", "port": 443,
              "protocol": "vless", "sniffing": '{"enabled":false}',
              "settings": json.dumps({"decryption": "none", "clients": [tunnel, {"id": USER, "email": "user1", "enable": True, "subId": "u"}]}),
              "streamSettings": json.dumps({"network": "tcp", "security": "tls", "tcpSettings": {},
                                            "tlsSettings": {"serverName": "a.test", "certificates": [cert]}})}
    inbound = a.call("/panel/api/inbounds/add", fields)
    ta = a.template()
    ta["routing"]["rules"] = [r for r in ta["routing"]["rules"] if r.get("outboundTag") != "portal-b"]
    # if the tunnel UUID ever becomes a normal login, send it out of A so the check sees it
    ta["routing"]["rules"] = [r for r in ta["routing"]["rules"] if r.get("user") != ["tunnel-b1", "tunnel-b2"]]
    ta["routing"]["rules"].append({"type": "field", "user": ["tunnel-b1", "tunnel-b2"], "outboundTag": "direct"})
    ta["routing"]["rules"].append({"type": "field", "inboundTag": [inbound["tag"]], "outboundTag": "portal-b"})
    a.save_template(ta)

    tb = b.template()
    base = [o for o in tb["outbounds"] if o["tag"] not in ("tunnel-a", "reverse-exit")]
    bridge = {"tag": "tunnel-a", "protocol": "vless",
              "settings": {"address": A, "port": 443, "id": TUNNEL, "encryption": "none", "reverse": {"tag": "bridge-a"}},
              "streamSettings": {"network": "tcp", "security": "tls",
                                 "tlsSettings": {"serverName": "a.test", "pinnedPeerCertSha256": pin}}}
    exit_ = {"tag": "reverse-exit", "protocol": "freedom",
             "settings": {"finalRules": [{"action": "block", "ip": ["geoip:private", B]}, {"action": "allow"}]}}
    tb["outbounds"] = base + [bridge, exit_]
    rules = [r for r in tb["routing"]["rules"] if "bridge-a" not in r.get("inboundTag", [])]

    def route(exit_tag):
        tb["routing"]["rules"] = rules + [{"type": "field", "inboundTag": ["bridge-a"], "outboundTag": exit_tag}]
        b.save_template(tb)

    route("reverse-exit")
    user_client(1081, USER, pin)
    user_client(1082, TUNNEL, pin)

    tunnel_state("fresh")
    got = udp(1081)
    check("UDP leaves through B", got == B, got)
    got = get(1081, "http://localhost:2053/")
    check("private address on B is blocked", got == "FAILED", got[:60])

    got = get(1081, f"http://{B}:2053/")
    check("B's own address is blocked", got == "FAILED", got[:60])
    got = get(1081, "http://target/")
    check("a hostname is resolved and reached through B", got == B, got)

    b2 = Panel(2103)
    t2 = b2.template()
    t2["outbounds"] = [o for o in t2["outbounds"] if o["tag"] not in ("tunnel-a", "reverse-exit")] + [bridge, exit_]
    t2["routing"]["rules"].append({"type": "field", "inboundTag": ["bridge-a"], "outboundTag": "reverse-exit"})
    b2.save_template(t2)
    time.sleep(8)
    for down, up, other in (("b1", "b2", B2), ("b2", "b1", B)):
        subprocess.run(COMPOSE + ["stop", down], capture_output=True)
        time.sleep(4)
        got = get(1081)
        check(f"two bridges, {down} down: {up} carries the traffic", got == other, got)
        subprocess.run(COMPOSE + ["start", down], capture_output=True)
        time.sleep(12)
    subprocess.run(COMPOSE + ["stop", "b2"], capture_output=True)
    time.sleep(3)

    route("direct")
    time.sleep(8)
    got = get(1081)
    check("plain 'direct' as exit passes nothing", got == "FAILED", got)
    route("reverse-exit")

    client_url = f"/panel/api/inbounds/updateClient/{TUNNEL}"
    for stage, enable in (("client edit", True), ("client disabled", False), ("client enabled again", True)):
        a.call(client_url, {"id": inbound["id"], "settings": json.dumps({"clients": [dict(tunnel, enable=enable, comment=stage)]})})
        if enable:
            tunnel_state(stage)
        else:
            time.sleep(8)
            got = get(1081)
            check(f"{stage}: user gets nothing", got == "FAILED", got)
    a.call(f"/panel/api/inbounds/{inbound['id']}/resetClientTraffic/tunnel-b1", {})
    tunnel_state("traffic reset")
    # an edit that says nothing about reverse (API, scripts) must not open the UUID
    bare = {k: v for k, v in tunnel.items() if k != "reverse"}
    a.call(client_url, {"id": inbound["id"], "settings": json.dumps({"clients": [bare]})})
    tunnel_state("edit without reverse")
    plain = {"id": str(uuid.uuid4()), "email": "plain", "enable": True, "subId": "p", "reverse": None}
    a.call("/panel/api/inbounds/addClient", {"id": inbound["id"], "settings": json.dumps({"clients": [plain]})})
    a.restart()
    running = a.call("/panel/api/server/status")["xray"]["state"]
    check("a client with \"reverse\": null keeps the core up", running == "running", running)
    a.call(client_url, {"id": inbound["id"], "settings": json.dumps({"clients": [dict(tunnel, expiryTime=1000, totalGB=1)]})})
    tunnel_state("limits set on the tunnel client")
    # the path the panel's own tunnel creation will use: a client added to a running inbound
    second = dict(tunnel, id=str(uuid.uuid4()), email="tunnel-b2", subId="t2")
    a.call("/panel/api/inbounds/addClient", {"id": inbound["id"], "settings": json.dumps({"clients": [second]})})
    user_client(1083, second["id"], pin)
    time.sleep(8)
    got = get(1083)
    check("added tunnel client: UUID is not a normal login", got == "FAILED", got)
    current = a.call(f"/panel/api/inbounds/get/{inbound['id']}")
    a.call(f"/panel/api/inbounds/update/{inbound['id']}", dict(fields, remark="edited", settings=current["settings"]))
    tunnel_state("inbound edit")
    a.restart()
    tunnel_state("A restarted")

    # an outbound test on B must not open a second bridge to A
    def peers():  # every connection from B to A, closed ones included
        return set(sh("a", f"netstat -tn | grep ':443 .*{B}:' | awk '{{print $5}}'").split())
    before, new, reply = peers(), set(), []
    test = threading.Thread(target=lambda: reply.append(b.call("/panel/xray/testOutbound",
                            {"outbound": json.dumps(tb["outbounds"][0]), "allOutbounds": json.dumps(tb["outbounds"])})))
    test.start()
    copied = False
    while test.is_alive():  # sample while the temporary core is alive
        new |= peers() - before
        copied = copied or sh("b1", "grep -l bridge-a /app/bin/xray_test_*.json 2>/dev/null") != ""
    result = reply[0] if reply else None
    check("outbound test config has no bridge in it", not copied, copied)
    check("outbound test on B ran", (result or {}).get("success") is True, result)
    check("outbound test on B opens no extra carrier", not new, new)

    subprocess.run(COMPOSE + ["stop", "b1"], capture_output=True)
    time.sleep(3)
    got = get(1081)
    check("B down: request fails, A's address is never used", got == "FAILED", got)
    got = udp(1081)
    check("B down: UDP fails too", got == "FAILED", got)
    subprocess.run(COMPOSE + ["start", "b1"], capture_output=True)
    time.sleep(12)
    got = get(1081)
    check("B back: tunnel returns by itself", got == B, got)

    ta = a.template()
    ta["routing"]["balancers"] = [{"tag": "bal", "selector": ["portal"]}]
    ta["routing"]["rules"] = [{"type": "field", "inboundTag": [inbound["tag"]], "balancerTag": "bal"}
                              if r.get("outboundTag") == "portal-b" else r for r in ta["routing"]["rules"]]
    a.save_template(ta)
    time.sleep(8)
    got = get(1081)
    check("balancer over the portal, B up: leaves through B", got == B, got)
    subprocess.run(COMPOSE + ["stop", "b1"], capture_output=True)
    a.restart()
    got = get(1081)
    check("balancer over the portal, B down: never A's address", got == "FAILED", got)

    print(f"{len(failed)} failed")
    raise SystemExit(1 if failed else 0)


main()
