#!/usr/bin/env python3
"""What is saved but not applied yet, and what happens while something is replaced, must
never send anybody another way: real panel, real Xray.

Runs like exits_sub_test.py: exits_pending_test.py <dir with x-ui and bin/> rules|subs"""
import base64, http.server, json, re, socket, struct, subprocess, sys, threading, time, uuid
import exits_test as t

ABROAD, PART = "45.67.89.1", sys.argv[2]
check = t.check
def domain(port, name):
    """the way of a request for a name"""
    try:
        s = socket.create_connection(("127.0.0.1", port), 3); s.settimeout(3); s.sendall(b"\5\1\0"); t.rx(s, 2)
        s.sendall(b"\5\1\0\3" + bytes([len(name)]) + name.encode() + struct.pack(">H", 7777)); r = t.rx(s, 4); t.rx(s, {1: 4, 4: 16}[r[3]] + 2)
        s.sendall(b"x"); return chr(t.rx(s, 1)[0])
    except OSError: return "-"
def restart(): t.call("/panel/api/server/restartXrayService", {}); time.sleep(3)
def edit_someone(ib, own):
    """any change of a client brings the rules up to date"""
    edit_someone.n += 1; t.update(ib, own, t.user("carol", own, [t.exit_id("nl")], comment=str(edit_someone.n))); time.sleep(1)
edit_someone.n = 0

def rules():
    ali, bob, carol = (str(uuid.uuid4()) for _ in range(3)); de, nl, best = map(t.exit_id, ("de", "nl", "best"))
    def setup(x):
        x["outbounds"] = [t.free("direct", 9003), t.free("de", 9001), t.free("nl", 9002)] + [o for o in x["outbounds"] if o["tag"] != "direct"]
        x["routing"]["balancers"] = [{"tag": "best", "selector": ["de"]}]
        x["routing"]["rules"] += [{"type": "field", "port": "6666", "user": "ali", "outboundTag": "blocked"}, {"type": "field", "port": "6667", "user": ["regexp:^ali$"], "outboundTag": "blocked"}]
        x["dns"] = {"hosts": {"site.test": "1.2.3.4"}, "servers": ["127.0.0.1"]}
    t.template(setup)
    vl = t.inbound("vless", 2443, [t.user("ali", ali, [de, best]), t.user("bob", bob, [nl]), t.user("carol", carol, [nl])]); restart(); pid = t.core()
    link = lambda own, i: t.Link("vless", 2443, t.secret("vless", own, i)); a, b, g = link(ali, de), link(bob, nl), link(ali, best)
    check("ways", a.way() + b.way() + g.way(), "ABA")
    check("a block written as text is only for that client", a.way(6666) + b.way(6666), "-B")
    check("a pattern finds the destinations of its client", a.way(6667) + b.way(6667), "-B")

    seen, busy = [], [True]
    def watch():
        while busy: seen.append(g.way())
    watchers = [threading.Thread(target=watch) for _ in range(8)]
    for w in watchers: w.start()
    def other(x):
        o = next(o for o in x["outbounds"] if o["tag"] == "de"); o["settings"]["userLevel"] = 1 - o["settings"].get("userLevel", 0)
    for _ in range(25): t.template(other); t.call("/panel/xray/applyLive", {})
    busy.clear()
    for w in watchers: w.join()
    check(f"never the default way while the outbound of a balancer is replaced ({len(seen)} requests, {seen.count('D')} leaked)", "D" in seen, False)
    check("the balancer is free again", g.way(), "A")

    def swap(x):
        x["outbounds"] = [o for o in x["outbounds"] if o["tag"] != "de"]
        next(o for o in x["outbounds"] if o["tag"] == "nl")["tag"] = "de"; x["exits"] = [{"id": nl, "tag": "de", "name": "nl"}]
    t.template(swap); edit_someone(vl, carol)
    check("a tag that means something else after the next apply", b.way(), "B")
    check("no restart so far", t.core(), pid)
    check("which only a restart can apply", t.call("/panel/xray/applyLive", {}, ok=False)["success"], False)
    check("so nobody leaves through the exit of another", a.way() + b.way(), "AB")
    restart(); check("and after it", lambda: b.way() + a.way(), "B-")

    page = json.loads(t.call("/panel/xray/", {})["obj"]); x = page["xraySetting"]; x = json.loads(x) if isinstance(x, str) else x
    x["routing"]["rules"].insert(1, {"type": "field", "ruleTag": "~geo-1-d", "domain": ["regexp:("], "outboundTag": "direct"})
    check("a pattern the core would not start with is refused", t.call("/panel/xray/update", {"xraySetting": json.dumps(x), "outboundTestUrl": page["outboundTestUrl"]}, ok=False)["success"], False)
    for strategy, want in (("IPIfNonMatch", "B"), ("IPOnDemand", "D")):  # the first is why the page advises the second
        t.template(lambda x: x["routing"].update(domainStrategy=strategy, rules=[{"type": "field", "ruleTag": "~geo-1-i", "ip": ["1.2.3.0/24"], "outboundTag": "direct"}] + [r for r in x["routing"]["rules"] if r.get("ruleTag") != "~geo-1-i"])); restart()
        check(f"a name that leads to a Geo address, {strategy}", domain(b.port, "site.test"), want)

def subs():
    subprocess.run(["ip", "addr", "add", ABROAD + "/32", "dev", "lo"], check=True)
    link = lambda n: "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:pw").decode().rstrip("=") + f"@{ABROAD}:{4440 + n}?type=tcp#{n}"
    class Sub(http.server.BaseHTTPRequestHandler):
        slow = 0
        def do_GET(self): time.sleep(Sub.slow); self.send_response(200); self.end_headers(); self.wfile.write("\n".join(link(int(n)) for n in self.path[1:].split("-")).encode())
        def log_message(self, *a): pass
    threading.Thread(target=http.server.ThreadingHTTPServer((ABROAD, 8088), Sub).serve_forever, daemon=True).start()
    t.serve(9104, "4"); abroad = []
    for f, ns in (("abroad", (1, 2, 3)), ("mortal", (4,))):
        json.dump({"log": {"loglevel": "none"}, "inbounds": [{"tag": f"i{n}", "listen": ABROAD, "port": 4440 + n, "protocol": "shadowsocks", "settings": {"method": "aes-256-gcm", "password": "pw", "network": "tcp"}} for n in ns],
                   "outbounds": [t.free(f"o{n}", 9100 + n) for n in ns], "routing": {"rules": [{"type": "field", "inboundTag": [f"i{n}"], "outboundTag": f"o{n}"} for n in ns]}}, open(f"/tmp/{f}.json", "w"))
        abroad.append(subprocess.Popen([t.APP + "/bin/xray-linux-arm64", "run", "-c", f"/tmp/{f}.json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    t.clients.extend(abroad)
    ali, carol = str(uuid.uuid4()), str(uuid.uuid4()); de, fr = t.exit_id("germany"), t.exit_id("france")
    source = lambda n: {"url": f"http://{ABROAD}:8088/{n}", "hours": 1}
    def setup(x):
        x["outbounds"] = [t.free("direct", 9003), t.free("nl", 9002)] + [o for o in x["outbounds"] if o["tag"] != "direct"]
        x["exits"] = [{"id": de, "tag": "germany", "name": "g", "source": source("4-1")}, {"id": fr, "tag": "france", "name": "f", "source": source(2)}]
        x["routing"]["balancers"] = [{"tag": tag, "selector": ["blocked"]} for tag in ("germany", "france")]
    page = json.loads(t.call("/panel/xray/", {})["obj"])["xraySetting"]; t.call("/panel/xray/update", {"xraySetting": page if isinstance(page, str) else json.dumps(page), "outboundTestUrl": "http://1.2.3.4/"})
    t.template(setup); vl = t.inbound("vless", 2443, [t.user("ali", ali, [de, fr]), t.user("carol", carol, [t.exit_id("nl")])]); restart()
    for i in (de, fr): t.call("/panel/xray/exits/refresh", {"id": i})
    g, f = (t.Link("vless", 2443, t.secret("vless", ali, i)) for i in (de, fr)); pid = t.core()
    check("ways", lambda: g.way() + f.way(), "42")
    # a new address is saved and downloaded, the page would apply it now, but that fails or never comes
    t.template(lambda x: x["exits"][0].update(source=source(3))); t.call("/panel/xray/exits/refresh", {"id": de})
    check("a download for an address that is not applied", g.way(), "4"); edit_someone(vl, carol); check("and after an edit of a client", g.way(), "4")
    abroad[1].kill(); check("the exit in use still changes over when its configuration dies", g.way, "1", 45)
    # an exit is deleted, but not applied; the panel tidies up once a minute
    def drop(x): x["exits"] = x["exits"][:1]; x["routing"]["balancers"] = x["routing"]["balancers"][:1]
    t.template(drop); time.sleep(63); edit_someone(vl, carol)
    check("a deletion that is not applied", g.way() + f.way(), "12")
    t.call("/panel/xray/applyLive", {}); check("applied", lambda: g.way() + f.way(), "3-")
    # saved and applied by hand, without the download
    t.template(lambda x: x["exits"][0].update(source=source(2))); t.call("/panel/xray/applyLive", {}); check("a new address applied by hand is downloaded at once", g.way, "2", 10)
    # a choice made while a new address waits, which has the same configuration
    info = lambda: next(e for e in t.call("/panel/xray/exits")["obj"]["subs"] if e["id"] == de)
    def address(n): t.template(lambda x: x["exits"][0].update(source=source(n))); t.call("/panel/xray/exits/refresh", {"id": de})
    address("2-1"); t.call("/panel/xray/applyLive", {}); t.call("/panel/xray/exits/choose", {"id": de, "key": next(m["key"] for m in info()["members"] if m["name"] == "1")})
    check("pinned", lambda: (g.way(), info()["pinned"]), ("1", True))
    address("3-1"); check("also with the new address", (g.way(), info()["pinned"]), ("1", True))
    t.call("/panel/xray/exits/choose", {"id": de}); t.call("/panel/xray/applyLive", {}); check("given back before the new address was applied", (g.way(), info()["pinned"]), ("1", False))
    t.call("/panel/xray/exits/choose", {"id": de, "key": next(m["key"] for m in info()["members"] if m["name"] == "1")}); Sub.slow = 3
    wait = threading.Thread(target=address, args=("2-1",)); wait.start(); time.sleep(1.5); t.call("/panel/xray/exits/choose", {"id": de}); wait.join(); Sub.slow = 0
    t.call("/panel/xray/applyLive", {}); check("given back during the download", (g.way(), info()["pinned"]), ("1", False))
    check("no restart in all of this", t.core(), pid)

panel = t.start(); {"rules": rules, "subs": subs}[PART]()
for p in t.clients: p.kill()
panel.terminate(); print("panel log:", *[l for l in open("/tmp/panel.log") if re.search("panic|ERROR|need a restart", l)][-6:]); print("FAILED: " + "; ".join(t.FAILED) if t.FAILED else "all passed"); sys.exit(bool(t.FAILED))
