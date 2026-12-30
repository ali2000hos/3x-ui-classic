#!/usr/bin/env python3
"""A group of ways to the same place: two outbounds whose names begin alike and the portal of a
reverse tunnel. Real panel, real Xray, real tunnel. Runs like exits_test.py."""
import json, os, re, subprocess, sys, time, uuid
import exits_test as t

alive = {"A": True}
def fragile(port, letter):
    """like serve(), but it can go down"""
    import socket, threading
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(64)
    def one(c):
        try:
            while (d := c.recv(65536)) and alive[letter]: c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n" if d[:4] == b"GET " else letter.encode() * 1000)
        except OSError: pass
        c.close()
    def loop():
        while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
fragile(9011, "A")

bridge = None
def reverse(on, cred):
    """the server abroad that connects by itself; its exit answers 3"""
    global bridge
    if bridge: bridge.kill(); bridge.wait(); bridge = None
    if not on: return
    json.dump({"log": {"loglevel": "none"}, "outbounds": [t.free("out", 9103), {"tag": "up", "protocol": "vless", "settings": {"address": "127.0.0.1", "port": 2444, "id": cred, "encryption": "none", "reverse": {"tag": "back"}}, "streamSettings": {"network": "raw", "security": "none"}}],
               "routing": {"rules": [{"type": "field", "inboundTag": ["back"], "outboundTag": "out"}]}}, open("/tmp/bridge.json", "w"))
    bridge = subprocess.Popen([t.APP + "/bin/xray-linux-arm64", "run", "-c", "/tmp/bridge.json"], stdout=open("/tmp/bridge.log", "w"), stderr=subprocess.STDOUT); t.clients.append(bridge)
def until(name, want, get, limit):
    end = time.time() + limit; begin = time.time()
    while (got := get()) != want and time.time() < end: time.sleep(0.5)
    t.check(f"{name} ({time.time() - begin:.0f} s)", got, want)
def info(): return t.call("/panel/xray/exits")["obj"]["subs"][0]
def choose(tag, gid): t.call("/panel/xray/exits/choose", {"id": gid, "key": t.exit_id(tag)} if tag else {"id": gid})

def main():
    panel, gid, ali, tunnel, check = t.start(), "0a1b2c3d", str(uuid.uuid4()), str(uuid.uuid4()), t.check
    t.inbound("vless", 2444, [t.user("tunnel", tunnel, reverse={"tag": "portal"})])
    def setup(x):
        x["outbounds"] = [t.free("direct", 9003), t.free("nord", 9011), t.free("nord-2", 9002)] + [o for o in x["outbounds"] if o["tag"] != "direct"]
        x["exits"] = [{"id": gid, "tag": "best", "name": "Best", "source": {"tags": ["nord", "nord-2", "portal"]}}]
        x["routing"]["balancers"] = [{"tag": "best", "selector": ["blocked"]}]
        x["routing"]["rules"] += [{"type": "field", "port": "7000", "balancerTag": "best"}, {"type": "field", "port": "6666", "outboundTag": "blocked"}]
    t.template(setup)
    x = json.loads(t.call("/panel/xray/", {})["obj"])["xraySetting"]; t.call("/panel/xray/update", {"xraySetting": x if isinstance(x, str) else json.dumps(x), "outboundTestUrl": "http://1.2.3.4/"})
    t.inbound("vless", 2443, [t.user("ali", ali, [gid])])
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(3); reverse(True, tunnel)
    pid = t.core(); base, best = t.Link("vless", 2443, ali), t.Link("vless", 2443, t.secret("vless", ali, gid))
    check("the first one carries, for the link and for a manual rule", best.way() + base.way(7000) + base.way() + t.udp(best.port, 6666), "AAD-")
    check("members", [m["name"] for m in info()["members"]] + [info()["group"]], ["nord", "nord-2", "portal", True])
    until("all three are measured, the tunnel too", [True] * 3, lambda: [m["alive"] for m in info()["members"]], 40)
    choose("nord-2", gid); check("another one, never the one whose name begins alike", {best.way() for _ in range(12)}, {"B"})
    check("udp too", t.udp(best.port), "B")
    used = lambda: (lambda x: x["up"] + x["down"])(t.call("/panel/api/inbounds/getClientTraffics/ali")["obj"])
    time.sleep(11); before = used(); t.tcp(best.port, rounds=300); time.sleep(11); end = time.time() + 30
    while used() == before and time.time() < end: time.sleep(1)  # the ten-second job runs late on a busy machine
    grown = used() - before; check(f"traffic through a group counts once ({grown} bytes)", 550_000 < grown < 720_000, True)
    choose("portal", gid); check("through the reverse tunnel", best.way() + base.way(7000), "33")
    check("a block rule still holds", best.way(6666), "-")
    reverse(False, tunnel); time.sleep(1); check("tunnel down and pinned: blocked, not direct", best.way() + base.way(7000), "--")
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(3); check("the same after a restart", best.way() + base.way(7000) + base.way(), "--D")
    pid = t.core(); choose("", gid); until("free again: it leaves the dead tunnel", True, lambda: best.way() in "AB", 45)
    choose("nord", gid); choose("", gid); check("back on the first", best.way(), "A")
    alive["A"] = False; until("the one in use goes down", "B", best.way, 45); check("no restart", t.core(), pid)
    # saved is not applied: nothing the panel does by itself may bring it into the core
    ib = next(i["id"] for i in t.call("/panel/api/inbounds/list")["obj"] if i["port"] == 2443)
    def saved(change):
        t.template(change); t.update(ib, ali, t.user("ali", ali, [gid], comment=str(uuid.uuid4()))); time.sleep(6); return {best.way(), base.way(7000)}
    def members(*tags): return lambda x: x["exits"][0].update(source={"tags": list(tags)})
    def gone(x): x["exits"] = []; x["routing"]["balancers"] = []; x["routing"]["rules"] = [r for r in x["routing"]["rules"] if r.get("balancerTag") != "best"]
    check("other members, saved only", saved(members("nord")), {"B"})
    kept = json.loads(json.dumps(json.loads(t.call("/panel/xray/", {})["obj"])["xraySetting"])); kept = json.loads(kept) if isinstance(kept, str) else kept
    check("a member that is not applied cannot be chosen", (saved(members("nord", "nord-2", "direct")), t.call("/panel/xray/exits/choose", {"id": gid, "key": t.exit_id("direct")}, ok=False)["success"], best.way()), ({"B"}, False, "B"))
    t.template(members("nord"))
    check("the group taken out, saved only", saved(gone), {"B"})
    t.template(lambda x: (x.clear(), x.update(kept))); t.call("/panel/xray/applyLive", {}); check("applied: the only member is down", best.way, "-")
    t.template(members("nord", "nord-2")); t.call("/panel/xray/applyLive", {}); until("a member more, applied: it takes over", "B", best.way, 45)
    check("and still no restart", t.core(), pid)
    for p in t.clients: p.kill()
    panel.terminate(); print("panel log:", *[l for l in open("/tmp/panel.log") if re.search("panic|ERROR|exit ", l)][-8:]); print("FAILED: " + ", ".join(t.FAILED) if t.FAILED else "all passed"); sys.exit(bool(t.FAILED))
main()
