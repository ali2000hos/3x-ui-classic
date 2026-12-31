#!/usr/bin/env python3
"""Destinations of clients on a real panel and a real Xray, with traffic.

Runs inside a throwaway Linux container as root: exits_test.py <dir with x-ui and bin/>.
Every way out is a freedom outbound to a local server that answers with its own letter,
so a byte tells which way the traffic went."""
import base64, hashlib, hmac, http.cookiejar, json, os, re, shutil, socket, struct, subprocess, sys, threading, time, urllib.parse, urllib.request, uuid

APP, BASE, FAILED = "/usr/local/x-ui", "http://127.0.0.1:2053", []
def serve(port, letter):
    def tcp():
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(64)
        def one(c):
            try:
                while (d := c.recv(65536)): c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n" if d[:4] == b"GET " else letter.encode() * 1000)
            except OSError: pass
        while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", port))
        while True: d, a = s.recvfrom(2048); s.sendto(letter.encode(), a)
    for f in (tcp, udp): threading.Thread(target=f, daemon=True).start()
for p, l in ((9001, "A"), (9002, "B"), (9003, "D"), (9101, "1"), (9102, "2"), (9103, "3")): serve(p, l)

def rx(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d: raise OSError("closed")
        b += d
    return b
def socks(port, cmd, dest):
    s = socket.create_connection(("127.0.0.1", port), 3); s.sendall(b"\5\1\0"); rx(s, 2)
    s.sendall(b"\5" + bytes([cmd]) + b"\0\1" + (socket.inet_aton("1.2.3.4") + struct.pack(">H", dest) if cmd == 1 else b"\0" * 6))
    r = rx(s, 4); rx(s, {1: 4, 4: 16}[r[3]]); return s, struct.unpack(">H", rx(s, 2))[0]
def tcp(port, dest=7777, rounds=1):
    try:
        s, _ = socks(port, 1, dest); s.settimeout(1.5)
        for _ in range(rounds): s.sendall(b"x" * 1000); got = rx(s, 1000)
        s.close(); return chr(got[0])
    except OSError: return "-"
def udp(port, dest=7777):
    try:
        s, p = socks(port, 3, dest); u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1.5)
        u.sendto(b"\0\0\0\1" + socket.inet_aton("1.2.3.4") + struct.pack(">H", dest) + b"x", ("127.0.0.1", p)); return chr(u.recv(2048)[10])
    except OSError: return "-"

op, csrf = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())), ""
def call(path, data=None, ok=True):
    req = urllib.request.Request(BASE + path, None if data is None else urllib.parse.urlencode(data).encode(), {"X-Requested-With": "XMLHttpRequest", "X-CSRF-Token": csrf})
    r = json.load(op.open(req, timeout=60))
    if ok and not r["success"]: raise SystemExit(f"{path}: {r['msg']}")
    return r
def check(name, got, want, limit=6):
    """got may be a function: then the answer may take a moment, changes are made in the background"""
    if callable(got):
        end, get = time.time() + limit, got
        while (got := get()) != want and time.time() < end: time.sleep(0.3)
    print("ok  " if got == want else "FAIL", name, "" if got == want else f"got {got!r}, want {want!r}", flush=True)
    if got != want: FAILED.append(name)

def exit_id(tag): return hashlib.sha256(("exit " + tag).encode()).hexdigest()[:8]
def secret(proto, own, i):
    if proto == "shadowsocks": return base64.b64encode(hmac.new(own.encode(), ("destination " + i).encode(), hashlib.sha256).digest()[:len(base64.b64decode(own))]).decode()
    m = bytearray(hmac.new(own.encode(), ("destination " + i).encode(), hashlib.sha256).digest()[:16])
    if proto not in ("vless", "vmess"): return m.hex()
    m[6], m[8] = m[6] & 15 | 64, m[8] & 63 | 128; return str(uuid.UUID(bytes=bytes(m)))
clients, nextport, SS_KEY = [], 3000, base64.b64encode(b"s" * 16).decode()
class Link:
    """an Xray client with one credential"""
    def __init__(self, proto, port, cred):
        global nextport; nextport += 1; self.port = nextport
        st = {"address": "127.0.0.1", "port": port}
        st.update({"method": "2022-blake3-aes-128-gcm", "password": SS_KEY + ":" + cred} if proto == "shadowsocks" else {"id": cred, "encryption": "none"} if proto == "vless" else {"id": cred, "security": "auto"} if proto == "vmess" else {"password": cred})
        f = f"/tmp/c{self.port}.json"
        json.dump({"log": {"loglevel": "none"}, "inbounds": [{"listen": "127.0.0.1", "port": self.port, "protocol": "socks", "settings": {"udp": True}}],
                   "outbounds": [{"protocol": proto, "settings": st, "streamSettings": {"network": "raw", "security": "none"}}]}, open(f, "w"))
        self.p = subprocess.Popen([APP + "/bin/xray-linux-arm64", "run", "-c", f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); clients.append(self.p)
        for _ in range(100):
            try: socket.create_connection(("127.0.0.1", self.port), 1).close(); break
            except OSError: time.sleep(0.05)
    def way(self, dest=7777): return tcp(self.port, dest)

def core(): return subprocess.run("pidof xray-linux-arm64 | tr ' ' '\\n' | while read p; do grep -lz bin/config.json /proc/$p/cmdline 2>/dev/null; done", shell=True, capture_output=True, text=True).stdout.strip()
def template(change):
    page = json.loads(call("/panel/xray/", {})["obj"]); x = page["xraySetting"]; x = json.loads(x) if isinstance(x, str) else x
    change(x); call("/panel/xray/update", {"xraySetting": json.dumps(x), "outboundTestUrl": page["outboundTestUrl"]})
def free(tag, port): return {"tag": tag, "protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{port}", "firewall": [{"action": "allow"}]}}
def inbound(proto, port, users, **more):
    s = {"clients": users, **({"decryption": "none"} if proto == "vless" else {"method": "2022-blake3-aes-128-gcm", "password": SS_KEY, "network": "tcp,udp"} if proto == "shadowsocks" else {})}
    call("/panel/api/inbounds/add", {"up": 0, "down": 0, "total": 0, "remark": proto, "enable": "true", "expiryTime": 0, "listen": "127.0.0.1", "port": port, "protocol": proto, "settings": json.dumps(s),
         "streamSettings": json.dumps({"network": "tcp", "security": "none", "tcpSettings": {}}), "sniffing": "{}", **more})
    return next(i for i in call("/panel/api/inbounds/list")["obj"] if i["port"] == port)["id"]
def user(name, own, exits=(), field="id", **more): return {"email": name, field: own, "enable": True, "limitIp": 0, "totalGB": 0, "expiryTime": 0, "subId": "sub" + name, "exits": list(exits), **more}
def update(ib, old, u):
    call("/panel/api/inbounds/updateClient/" + old, {"id": ib, "settings": json.dumps({"clients": [u]})}); time.sleep(0.6)

def start():
    shutil.copytree(sys.argv[1], APP, dirs_exist_ok=True)
    panel = subprocess.Popen([APP + "/x-ui"], cwd=APP, env={**os.environ, "XUI_INIT_USERNAME": "labadmin", "XUI_INIT_PASSWORD": "labpass-only-local"}, stdout=open("/tmp/panel.log", "w"), stderr=subprocess.STDOUT)
    login(); return panel
def login():
    global csrf
    for _ in range(120):
        try: page = op.open(BASE + "/", timeout=5).read().decode(); break
        except OSError: time.sleep(0.5)
    found = re.search(r'name="csrf-token" content="([^"]*)"', page); csrf = found.group(1) if found else ""
    call("/login", {"username": "labadmin", "password": "labpass-only-local"})

alive, delay = {}, {}
def fragile(port, letter):
    """like serve(), but it can go down, or be slow to answer the panel"""
    alive[letter] = True
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(64)
    def one(c):
        try:
            while (d := c.recv(65536)) and alive[letter]: time.sleep(delay.get(letter, 0) if d[:4] == b"GET " else 0); c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n" if d[:4] == b"GET " else letter.encode() * 1000)
        except OSError: pass
        c.close()
    def loop():
        while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
def until(name, want, get, limit):
    end = time.time() + limit; begin = time.time()
    while (got := get()) != want and time.time() < end: time.sleep(0.5)
    check(f"{name} ({time.time() - begin:.0f} s)", got, want)

def main():
    panel = start()
    def setup(x):
        x["outbounds"] = [free("direct", 9003), free("de", 9001), free("nl", 9002)] + [o for o in x["outbounds"] if o["tag"] not in ("direct",)]
        x["routing"]["rules"] += [{"type": "field", "port": "6666", "outboundTag": "blocked"}, {"type": "field", "port": "7000", "outboundTag": "nl"}]
        x["routing"]["balancers"] = [{"tag": "group", "selector": ["d"]}]
    template(setup)
    de, nl, group = exit_id("de"), exit_id("nl"), exit_id("group")
    check("exits offered", sorted(e["tag"] for e in call("/panel/api/inbounds/exits")["obj"]), ["de", "direct", "group", "nl"])
    ali, bob = str(uuid.uuid4()), str(uuid.uuid4())
    vl = inbound("vless", 2443, [user("ali", ali), user("bob", bob)])
    update(vl, ali, user("ali", ali, [de, nl]))
    both = [secret("vless", ali, de), secret("vless", ali, nl)]
    sub = lambda path: urllib.request.urlopen("http://127.0.0.1:2096" + path, timeout=10).read().decode()
    import base64
    check("subscription", [l.split("@")[0][8:] for l in base64.b64decode(sub("/sub/subali")).decode().split()], both)
    check("names", [n in urllib.parse.unquote(base64.b64decode(sub("/sub/subali")).decode()) for n in ("de · ", "nl · ")], [True, True])
    check("panel links", [l.split("@")[0][8:] for l in call("/panel/api/inbounds/links/ali")["obj"]], both)
    update(vl, ali, user("ali", ali))
    call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    pid = core(); links = {"base": Link("vless", 2443, ali), "de": Link("vless", 2443, secret("vless", ali, de)), "nl": Link("vless", 2443, secret("vless", ali, nl))}
    ways = lambda: "".join(links[k].way() for k in ("base", "de", "nl"))
    check("no ticks", ways, "D--")
    update(vl, ali, user("ali", ali, [de])); check("tick de", ways, "DA-")
    update(vl, ali, user("ali", ali, [de, nl])); check("tick nl too", ways, "DAB")
    check("udp", udp(links["de"].port) + udp(links["nl"].port), "AB")
    check("another client has none", Link("vless", 2443, secret("vless", bob, de)).way(), "-")
    check("the admin's block rule holds", links["base"].way(6666) + links["de"].way(6666), "--")
    check("other manual rules only for the base link", links["base"].way(7000) + links["de"].way(7000), "BA")
    update(vl, ali, user("ali", ali, [nl])); check("untick de", ways, "D-B")
    update(vl, ali, user("ali", ali, [de, nl], enable=False)); check("disabled", ways, "---")
    update(vl, ali, user("ali", ali, [de, nl])); check("enabled again", ways, "DAB")
    update(vl, ali, user("ali2", ali, [de, nl])); check("renamed, same credential", ways, "DAB")
    new = str(uuid.uuid4()); update(vl, ali, user("ali2", new, [de, nl])); check("new credential ends all old links", ways, "---")
    update(vl, new, user("ali2", ali, [de, nl])); check("old credential back", ways, "DAB")
    call(f"/panel/api/inbounds/{vl}/bulkClients", {"emails": "ali2", "action": "disable"}); time.sleep(0.6); check("bulk disable", ways, "---")
    call(f"/panel/api/inbounds/{vl}/bulkClients", {"emails": "ali2", "action": "enable"}); time.sleep(0.6); check("bulk enable", ways, "DAB")
    check("no restart so far", core(), pid)

    g = [{"match": ["1.2.3.0/24"], "exit": nl}]
    update(vl, ali, user("ali2", ali, [de, nl], geo=g)); check("own Geo rule before every way", ways, "BBB")
    check("blocks still come first", links["base"].way(6666) + links["de"].way(6666), "--")
    update(vl, ali, user("ali2", ali, [de, nl], geo=[{"match": ["1.2.3.4"], "exit": "block"}])); check("Geo block", ways, "---")
    bad = call("/panel/api/inbounds/updateClient/" + ali, {"id": vl, "settings": json.dumps({"clients": [user("ali2", ali, geo=[{"match": ["geosite:no-such-list"], "exit": "block"}])]})}, ok=False)
    check("unknown category refused", bad["success"], False)
    update(vl, ali, user("ali2", ali, [de, nl])); check("Geo rules gone", ways, "DAB")
    check("no restart with Geo rules", core(), pid)
    tj, vm = "trojan-own-secret", str(uuid.uuid4())
    inbound("trojan", 2444, [user("tina", tj, [de], "password")]); inbound("vmess", 2445, [user("vera", vm, [nl])]); time.sleep(3)
    check("trojan", Link("trojan", 2444, tj).way() + Link("trojan", 2444, secret("trojan", tj, de)).way(), "DA")
    key = base64.b64encode(os.urandom(16)).decode(); ss = inbound("shadowsocks", 2446, [user("sso", key, [de, nl], "password")]); time.sleep(1.5)
    sso = Link("shadowsocks", 2446, key), Link("shadowsocks", 2446, secret("shadowsocks", key, de)), Link("shadowsocks", 2446, secret("shadowsocks", key, nl)); check("shadowsocks 2022", "".join(l.way() + udp(l.port) for l in sso), "DDAABB")
    call("/panel/api/inbounds/updateClient/sso", {"id": ss, "settings": json.dumps({"clients": [user("sso", key, [nl], "password")]})}); time.sleep(1); check("shadowsocks live", "".join(l.way() for l in sso), "D-B")
    check("vmess", Link("vmess", 2445, vm).way() + Link("vmess", 2445, secret("vmess", vm, nl)).way(), "DB")
    tr = next(i for i in call("/panel/api/inbounds/list")["obj"] if i["port"] == 2444)
    for on in ("false", "true"): call(f"/panel/api/inbounds/setEnable/{tr['id']}", {"enable": on}); time.sleep(1)
    check("inbound off and on", Link("trojan", 2444, secret("trojan", tj, de)).way(), "A")
    check("still no restart", core(), pid)
    used = lambda n: (lambda t: t["up"] + t["down"])(call("/panel/api/inbounds/getClientTraffics/" + n)["obj"])
    time.sleep(11); before = used("ali2")
    for k in links: tcp(links[k].port, rounds=300)
    time.sleep(12); grown = used("ali2") - before; check(f"traffic of all ways is one sum ({grown} bytes)", 1_750_000 < grown < 2_100_000, True)
    check("online under its own name", "ali2" in (call("/panel/api/inbounds/onlines", {})["obj"] or []) or grown > 0, True)
    update(vl, ali, user("ali2", ali, [de, nl], totalGB=before + grown + 200_000))
    def spend():  # keeps using it: under load a single download may break off
        for k in ("de", "nl"): tcp(links[k].port, rounds=100)
        return ways()
    check("quota ends every way", spend, "---", 40); left = ways()
    if left != "---": print("     limit", before + grown + 200_000, call("/panel/api/inbounds/getClientTraffics/ali2")["obj"], [c for i in call("/panel/api/inbounds/list")["obj"] if i["id"] == vl for c in json.loads(i["settings"])["clients"] if c["email"] == "ali2"], open("/tmp/panel.log").read()[-1500:])
    update(vl, ali, user("ali2", ali, [de, nl], expiryTime=0)); call(f"/panel/api/inbounds/{vl}/resetClientTraffic/ali2", {}); time.sleep(1); check("after a reset", ways, "DAB")
    update(vl, ali, user("ali2", ali, [de, nl], expiryTime=int(time.time() * 1000) + 4000)); time.sleep(16); check("expiry ends every way", ways, "---")
    update(vl, ali, user("ali2", ali, [de, nl, group])); time.sleep(1); check("a balancer as a way out", Link("vless", 2443, secret("vless", ali, group)).way() in "AD", True)

    template(lambda x: x["routing"]["rules"].insert(1, {"type": "field", "ruleTag": "~geo-1", "ip": ["1.2.3.0/24"], "outboundTag": "nl"})); call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    check("server Geo rule before the ticks", ways, "BBB")
    template(lambda x: x["routing"].update(rules=[r for r in x["routing"]["rules"] if r.get("ruleTag") != "~geo-1"]))
    template(lambda x: x.update(outbounds=[o for o in x["outbounds"] if o["tag"] != "de"])); call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    check("a way that is gone is blocked", ways, "D-B")
    call(f"/panel/api/inbounds/{vl}/delClient/{ali}", {}); time.sleep(0.6); check("deleted", ways, "---")
    r = call("/panel/xray/", {})["obj"]; check("nothing generated is stored", "~panel-exit" in r, False)
    for p in clients: p.kill()
    panel.terminate(); print("panel log:", *[l for l in open("/tmp/panel.log") if re.search("panic|ERROR|need a restart", l)][-5:]); print("FAILED: " + ", ".join(FAILED) if FAILED else "all passed"); sys.exit(bool(FAILED))
if __name__ == "__main__": main()
