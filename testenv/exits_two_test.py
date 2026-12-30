#!/usr/bin/env python3
"""Two servers with a real panel each, a third one that says who is asking, and real clients.

"ir" is where the users connect, "de" abroad. ir only knows the subscription of de. Started by
exits_two_test.sh, which gives every server its own container on a net with public addresses."""
import base64, hashlib, http.server, json, os, re, socket, ssl, struct, subprocess, sys, threading, time, urllib.request, uuid

IR, DE, NL, S = "45.67.89.20", "45.67.89.10", "45.67.89.30", "/s/"
WHO = {IR: "ir", DE: "de", NL: "nl"}

def prep():
    """keys and certificates for all of them"""
    def keys(kind): return re.findall(r": (\S+)", subprocess.run(["/app/bin/xray-linux-arm64", kind], capture_output=True, text=True).stdout)[:2]
    json.dump({"reality": keys("x25519"), "server": keys("wg"), "client": keys("wg")}, open(S + "keys.json", "w"))
    run = lambda *a, **k: subprocess.run(a, check=True, capture_output=True, **k)
    # self-signed: the core trusts its own list of authorities only, so links carry the pin
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30", "-subj", "/CN=lab", "-addext", "subjectAltName=DNS:de.test,DNS:ir.test,DNS:world.test", "-keyout", S + "key.pem", "-out", S + "cert.pem")

def world():
    """answers with the address it was asked from, and is the VPN server too"""
    class Who(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = self.client_address[0].encode(); self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    web, tls = (http.server.ThreadingHTTPServer(("0.0.0.0", p), Who) for p in (80, 443))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(S + "cert.pem", S + "key.pem"); context.set_alpn_protocols(["h2", "http/1.1"]);  # h2: Reality wants it from its target
    tls.socket = context.wrap_socket(tls.socket, server_side=True, do_handshake_on_connect=False)  # or one half-open connection stops all
    for h in (web, tls): threading.Thread(target=h.serve_forever, daemon=True).start()
    k = json.load(open(S + "keys.json"))
    json.dump({"log": {"loglevel": "warning"}, "inbounds": [{"port": 51820, "protocol": "wireguard", "settings": {"secretKey": k["server"][0], "peers": [{"publicKey": k["client"][1], "allowedIPs": ["10.7.0.2/32"]}]}}],
               "outbounds": [{"protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}]}, open("/tmp/wg.json", "w"))
    subprocess.Popen(["/app/bin/xray-linux-arm64", "run", "-c", "/tmp/wg.json"])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 5353))
    while True: _, a = u.recvfrom(2048); u.sendto(a[0].encode(), a)

if sys.argv[1] in ("prep", "world"): sys.exit(globals()[sys.argv[1]]())

import exits_test as t
class Panel:
    def __init__(self, base): self.kept = base, urllib.request.build_opener(urllib.request.HTTPCookieProcessor()), ""
    def __enter__(self): self.other, (t.BASE, t.op, t.csrf) = (t.BASE, t.op, t.csrf), self.kept
    def __exit__(self, *_): self.kept, (t.BASE, t.op, t.csrf) = (t.BASE, t.op, t.csrf), self.other
ir, de = Panel("http://127.0.0.1:2053"), Panel("http://de.test:2053")
keys, check = None, t.check

def pin(): return hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(S + "cert.pem").read())).hexdigest()
def tls(host, *alpn): return {"security": "tls", "tlsSettings": {"serverName": host, "alpn": list(alpn or ("h2", "http/1.1")), "settings": {"fingerprint": "chrome", "pinnedPeerCertSha256": [pin()]}, "certificates": [{"certificateFile": S + "cert.pem", "keyFile": S + "key.pem"}]}}
def reality(): return {"security": "reality", "realitySettings": {"show": False, "target": "world.test:443", "serverNames": ["world.test"], "privateKey": keys["reality"][0], "shortIds": ["ab12"], "settings": {"publicKey": keys["reality"][1], "fingerprint": "chrome", "spiderX": "/"}}}
RAW = {"network": "tcp", "tcpSettings": {"header": {"type": "none"}}}
def kinds(host):
    return {"vless-reality": ("vless", {**RAW, **reality()}), "vless-ws": ("vless", {"network": "ws", "wsSettings": {"path": "/w"}, **tls(host, "http/1.1")}), "vless-xhttp": ("vless", {"network": "xhttp", "xhttpSettings": {"path": "/x", "mode": "auto"}, **tls(host, "h2")}),
            "vless-grpc": ("vless", {"network": "grpc", "grpcSettings": {"serviceName": "g", "multiMode": False, "authority": ""}, **tls(host, "h2")}), "vmess-ws": ("vmess", {"network": "ws", "wsSettings": {"path": "/v"}, **tls(host, "http/1.1")}), "vmess": ("vmess", {**RAW, "security": "none"}),
            "trojan": ("trojan", {**RAW, **tls(host)}), "ss2022": ("shadowsocks", {**RAW, "security": "none"}), "hysteria2": ("hysteria", {"network": "hysteria", "hysteriaSettings": {"version": 2}, **tls(host, "h3")}),
            "hysteria2-ping": ("hysteria", {"network": "hysteria", "hysteriaSettings": {"version": 2}, **tls(host, "h3"), "finalmask": {"udp": [{"type": "xicmp", "settings": {"dgram": False, "ips": []}}]}})}  # inside ICMP echo
def client(name, kind, proto, sub, exits=()):
    secret = base64.b64encode(os.urandom(16)).decode()
    cred = {"vless": {"id": str(uuid.uuid4()), "flow": "xtls-rprx-vision" if kind == "vless-reality" else ""}, "vmess": {"id": str(uuid.uuid4()), "security": "auto"}, "trojan": {"password": secret.encode().hex()}, "shadowsocks": {"password": secret, "method": ""}, "hysteria": {"auth": secret}}[proto]
    return {"email": f"{name}-{kind}", "enable": True, "limitIp": 0, "totalGB": 0, "expiryTime": 0, "subId": sub, "exits": list(exits), **cred}
def inbounds(host, name, sub, exits=()):
    """one inbound per protocol, all of them with one client"""
    ids = {}
    for n, (kind, (proto, stream)) in enumerate(kinds(host).items()):
        if "finalmask" in stream: stream["externalProxy"] = [{"forceTls": "same", "dest": socket.gethostbyname(host), "port": 8441 + n, "remark": ""}]  # with ICMP the core wants an address, not a name
        t.call("/panel/api/inbounds/add", {"up": 0, "down": 0, "total": 0, "remark": kind, "enable": "true", "expiryTime": 0, "listen": "", "port": 8441 + n, "protocol": proto, "sniffing": "{}", "streamSettings": json.dumps(stream),
               "settings": json.dumps({"clients": [client(name, kind, proto, sub, exits)], **{"vless": {"decryption": "none", "encryption": "none"}, "shadowsocks": {"method": "2022-blake3-aes-128-gcm", "password": base64.b64encode(os.urandom(16)).decode(), "network": "tcp,udp"}, "hysteria": {"version": 2}}.get(proto, {})})})
    return {i["remark"]: i["id"] for i in t.call("/panel/api/inbounds/list")["obj"]}

class App:
    """what a user has: every configuration of the JSON subscription, each on its own local port"""
    def __init__(self, sub):
        answer = json.loads(urllib.request.urlopen("http://ir.test:2096/json/" + sub, timeout=20).read()); self.ports = {}
        ins, outs, rules = [], [], []
        for n, c in enumerate(answer if isinstance(answer, list) else [answer]):
            out, tag, port = c["outbounds"][0], f"o{n}", 4000 + n; out["tag"] = tag; outs.append(out); self.ports[c["remarks"]] = port
            ins.append({"tag": f"i{n}", "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": True}}); rules.append({"type": "field", "inboundTag": [f"i{n}"], "outboundTag": tag})
        json.dump({"log": {"loglevel": "warning"}, "inbounds": ins, "outbounds": outs, "routing": {"rules": rules}}, open("/tmp/app.json", "w"))
        self.p = subprocess.Popen([t.APP + "/bin/xray-linux-arm64", "run", "-c", "/tmp/app.json"], stdout=open("/tmp/app.log", "w"), stderr=subprocess.STDOUT); time.sleep(1)
    def port(self, *words): return next((p for r, p in self.ports.items() if all(w in r for w in words)), None)
source = iter(range(20000, 30000))
def who(port, udp=False):
    if port is None: return "no link"
    try:
        s = socket.create_connection(("127.0.0.1", port), 3); s.settimeout(4); s.sendall(b"\5\1\0"); t.rx(s, 2)
        s.sendall(b"\5\3\0\1" + b"\0" * 6 if udp else b"\5\1\0\1" + socket.inet_aton(NL) + struct.pack(">H", 80)); r = t.rx(s, 4); t.rx(s, {1: 4, 4: 16}[r[3]]); p = struct.unpack(">H", t.rx(s, 2))[0]
        if udp:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", next(source))); u.settimeout(4)  # never the same port twice: XUDP goes on with the session it knows from there
            u.sendto(b"\0\0\0\1" + socket.inet_aton(NL) + struct.pack(">H", 5353) + b"?", ("127.0.0.1", p)); return WHO.get(u.recv(2048)[10:].decode(), "?")
        s.sendall(b"GET / HTTP/1.0\r\n\r\n"); got = b""
        while d := s.recv(4096): got += d
        return WHO.get(got.rsplit(b"\n", 1)[-1].decode(), "-")
    except OSError: return "-"
def several(ports, **more):
    """all at the same time"""
    got = {}
    def one(k, p): got[k] = who(p, **more)
    threads = [threading.Thread(target=one, args=x) for x in ports.items()]
    for x in threads: x.start()
    for x in threads: x.join()
    return {k: got[k] for k in ports}
def until(name, want, get, limit):
    begin = time.time()
    while (got := get()) != want and time.time() - begin < limit: time.sleep(0.5)
    check(f"{name} ({time.time() - begin:.0f} s)", got, want)
def info(tag="germany"): return next(s for s in t.call("/panel/xray/exits")["obj"]["subs"] if s["tag"] == tag)
def template(change):
    """the panel's own steps: save, then apply without a restart"""
    t.template(change); return t.call("/panel/xray/applyLive", {})

def main():
    global keys
    keys = json.load(open(S + "keys.json"))
    panel = None
    with ir:
        panel = t.start()
        values = t.call("/panel/setting/all", {})["obj"]; values["subJsonEnable"] = True
        t.call("/panel/setting/update", {k: str(v).lower() if isinstance(v, bool) else v for k, v in values.items()})
        t.call("/panel/setting/restartPanel", {}); time.sleep(5); t.login()
    with de: t.login(); abroad = inbounds("de.test", "iran", "iran")
    print("abroad:", len(abroad), "protocols", flush=True)

    # 1. the subscription is added, nothing restarts
    germany, portal, nord = t.exit_id("germany"), t.exit_id("portal"), t.exit_id("nord")
    with ir:
        tunnel = client("tunnel", "vless-ws", "vless", "tunnel"); tunnel["reverse"] = {"tag": "portal"}
        t.call("/panel/api/inbounds/add", {"up": 0, "down": 0, "total": 0, "remark": "tunnel", "enable": "true", "expiryTime": 0, "listen": "", "port": 8500, "protocol": "vless", "sniffing": "{}", "settings": json.dumps({"clients": [tunnel], "decryption": "none"}), "streamSettings": json.dumps(kinds("ir.test")["vless-ws"][1])})
        x = json.loads(t.call("/panel/xray/", {})["obj"])["xraySetting"]; x = json.loads(x) if isinstance(x, str) else x
        # like WARP before: a WireGuard outbound is one of the few things that need the restart
        x["outbounds"].append({"tag": "nord", "protocol": "wireguard", "settings": {"secretKey": keys["client"][0], "noKernelTun": True, "address": ["10.7.0.2/32"], "peers": [{"publicKey": keys["server"][1], "endpoint": NL + ":51820"}]}})
        t.call("/panel/xray/update", {"xraySetting": json.dumps(x), "outboundTestUrl": f"http://{NL}/"})
        t.call("/panel/api/server/restartXrayService", {}); time.sleep(3); core = t.core()
        def add(x):
            x["exits"] = [{"id": germany, "tag": "germany", "name": "آلمان", "source": {"url": "http://de.test:2096/sub/iran", "hours": 1}}]
            x["routing"].setdefault("balancers", []).append({"tag": "germany", "selector": ["blocked"]})
        template(add); t.call("/panel/xray/exits/refresh", {"id": germany})
        check("the list of the server abroad arrives", (len(info()["members"]), info()["skipped"]), (len(abroad), 0))
        check("that needed no restart", t.core(), core)
        # 2. a user, and ticks
        mine = inbounds("ir.test", "ali", "subali", [germany, portal, nord])
    with de:
        def bridge(x):
            x["outbounds"].append({"tag": "up", "protocol": "vless", "settings": {"address": "ir.test", "port": 8500, "id": tunnel["id"], "encryption": "none", "reverse": {"tag": "back"}}, "streamSettings": {"network": "ws", "wsSettings": {"path": "/w"}, "security": "tls", "tlsSettings": {"serverName": "ir.test", "fingerprint": "chrome", "alpn": ["http/1.1"], "pinnedPeerCertSha256": pin()}}})
            # the exit the Reverse tab makes: the core lets a tunnel out only where a rule allows it
            x["outbounds"].append({"tag": "reverse-exit", "protocol": "freedom", "settings": {"firewall": [{"action": "block", "ip": ["geoip:private"]}, {"action": "allow"}]}})
            x["routing"]["rules"].append({"type": "field", "inboundTag": ["back"], "outboundTag": "reverse-exit"})
        t.template(bridge); t.call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    app = App("subali"); all_kinds = list(kinds("x"))
    ways = {f"{k} {w}": app.port(name, f"{k}-ali") for k in all_kinds for w, name in (("germany", "آلمان"), ("reverse", "portal"), ("vpn", "nord"))}
    check("one link per protocol and destination", len(app.ports), 3 * len(all_kinds))
    want = {k: "nl" if k.endswith("vpn") else "de" for k in ways}
    until("every protocol through every destination, tcp", want, lambda: several(ways), 25)
    until("and udp", want, lambda: several(ways, udp=True), 10)
    with ir:
        # every single way abroad carries, one after the other
        check("still no restart", t.core(), core); port = app.port("آلمان", "vless-reality-ali"); got = {}
        for m in info()["members"]: t.call("/panel/xray/exits/choose", {"id": germany, "key": m["key"]}); got[m["name"]] = who(port) + " " + who(port, udp=True)
        check("each protocol abroad, tcp and udp", got, {n: "de de" for n in got}); t.call("/panel/xray/exits/choose", {"id": germany})
        until("all measured", {True}, lambda: {m["alive"] for m in info()["members"]}, 60)
        # 3. the configuration in use dies
        used = next(m for m in info()["members"] if m["active"]); victim = abroad[next(k for k in all_kinds if f"{k}-iran" in used["name"])]
    with de: t.call(f"/panel/api/inbounds/del/{victim}", {})
    until(f"{used['name']} dies, another one takes over", "de", lambda: who(port), 60)
    with ir: check("without a restart", t.core(), core); check("and the tunnel and the VPN never noticed", (who(app.port("portal", "trojan-ali")), who(app.port("nord", "trojan-ali"))), ("de", "nl"))
    # 4. the whole server abroad is gone
    # packets are dropped: a route would not reach the UDP sockets that are already open
    tc = lambda args: subprocess.run("tc " + args, shell=True, check=True)
    def cut(): tc("qdisc add dev eth0 clsact"); tc(f"filter add dev eth0 egress protocol ip u32 match ip dst {DE}/32 action drop")
    cut(); seen = [who(port) for _ in range(3)]; check("server abroad gone: cut, never another way", set(seen), {"-"}); check("the VPN still works", who(app.port("nord", "trojan-ali")), "nl")
    time.sleep(18); tc("qdisc del dev eth0 clsact"); until("it is back", ("de", "de"), lambda: (who(port), who(app.port("portal", "trojan-ali"))), 60)
    with ir: check("still the same core", t.core(), core)
    # 5. restarts
    with ir: t.call("/panel/api/server/restartXrayService", {})
    until("after a restart of Xray", ("de", "de", "nl"), lambda: tuple(who(app.port(w, "ss2022-ali")) for w in ("آلمان", "portal", "nord")), 40)
    subprocess.run("kill $(pidof x-ui)", shell=True); time.sleep(3)
    subprocess.Popen([t.APP + "/x-ui"], cwd=t.APP, stdout=open("/tmp/panel.log", "a"), stderr=subprocess.STDOUT)
    until("after a restart of the panel", ("de", "de", "nl"), lambda: tuple(who(app.port(w, "ss2022-ali")) for w in ("آلمان", "portal", "nord")), 40)
    # 6. one quota, a cut destination, an exit that is deleted
    with ir:
        t.login(); time.sleep(11); used = t.call("/panel/api/inbounds/getClientTraffics/ali-ss2022")["obj"]; check("the traffic of all destinations counts for the client", used["up"] + used["down"] > 0, True)
        old = next(i for i in t.call("/panel/api/inbounds/list")["obj"] if i["remark"] == "trojan"); c = json.loads(old["settings"])["clients"][0]; c["exits"] = [portal]; t.update(old["id"], c["password"], c)
    until("an unticked destination is cut, the others stay", ("-", "de", "-"), lambda: tuple(who(app.port(w, "trojan-ali")) for w in ("آلمان", "portal", "nord")), 10)
    with ir:
        def remove(x):
            x["exits"] = []; x["routing"]["balancers"] = [b for b in x["routing"]["balancers"] if b["tag"] != "germany"]
        template(remove)
    until("the exit is deleted: cut, not direct", ("-", "de", "nl"), lambda: tuple(who(app.port(w, "vmess-ali")) for w in ("آلمان", "portal", "nord")), 10)
    log = open("/tmp/panel.log").read(); check("no panic", "panic" in log, False)
    print("panel log:", *[l for l in log.splitlines(True) if re.search("ERROR|exit ", l)][-12:]); print("FAILED: " + ", ".join(t.FAILED) if t.FAILED else "all passed"); os._exit(bool(t.FAILED))
main()
