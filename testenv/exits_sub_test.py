#!/usr/bin/env python3
"""An exit that is fed by the subscription of another server: real panel, real Xray.

Runs like exits_test.py, with NET_ADMIN: the "server abroad" needs a public address, since
the panel refuses private ones, so one is put on the loopback interface."""
import base64, http.server, json, os, re, subprocess, sys, threading, time, urllib.parse, uuid
import exits_test as t

ABROAD = "45.67.89.1"
subprocess.run(["ip", "addr", "add", ABROAD + "/32", "dev", "lo"], check=True)
answer = {"code": 200, "body": ""}
class Sub(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(answer["code"]); self.end_headers(); self.wfile.write(answer["body"].encode())
    def log_message(self, *a): pass
threading.Thread(target=http.server.ThreadingHTTPServer((ABROAD, 8088), Sub).serve_forever, daemon=True).start()

# made with "xray vlessenc": the core refuses VLESS without encryption to a public address
SERVER_KEY = "mlkem768x25519plus.native.600s.CJjVRASKIuwC1a2embwuxKGO1aIIxLIz__gONVuyBHM"
CLIENT_KEY = "mlkem768x25519plus.native.0rtt.PtbDwJQuzFBtjDTwBIv_KXwFRohfIqS2odg7Ts7n4g0"
server = None
def abroad(on, cred, second=None):
    """the server abroad: one inbound per protocol, each answers with its own digit"""
    global server
    if server: server.kill(); server.wait()
    port = {"vless": 4431, "ss": 4432, "vmess": 4433}
    ins = [{"tag": p, "listen": ABROAD, "port": port[p], "protocol": {"ss": "shadowsocks"}.get(p, p), "settings": {"method": "aes-256-gcm", "password": cred, "network": "tcp"} if p == "ss" else {"clients": [{"id": c} for c in (cred, second) if c], **({"decryption": SERVER_KEY} if p == "vless" else {})}} for p in on]
    outs = [{**t.free("x" + p, 9101 + i)} for i, p in enumerate(port)]
    rules = [{"type": "field", "inboundTag": [p], "outboundTag": "x" + p} for p in port]
    json.dump({"log": {"loglevel": "none"}, "inbounds": ins, "outbounds": outs, "routing": {"rules": rules}}, open("/tmp/abroad.json", "w"))
    server = subprocess.Popen([t.APP + "/bin/xray-linux-arm64", "run", "-c", "/tmp/abroad.json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); t.clients.append(server); time.sleep(0.7)
def links(cred):
    vm = base64.b64encode(json.dumps({"v": "2", "ps": "de vmess", "add": ABROAD, "port": 4433, "id": cred, "net": "tcp", "type": "none", "tls": "none", "scy": "auto"}).encode()).decode()
    return "\n".join([f"vless://{cred}@{ABROAD}:4431?type=tcp&security=none&encryption={CLIENT_KEY}#de%20vless", "ss://" + base64.urlsafe_b64encode(f"aes-256-gcm:{cred}".encode()).decode().rstrip("=") + f"@{ABROAD}:4432?type=tcp#de%20ss", "vmess://" + vm,
                      f"vless://{cred}@127.0.0.1:4431?type=tcp&security=none#inside", f"trojan://{cred}@{ABROAD}:4434?type=tcp&security=none#refused%20by%20the%20core", "unknown://x",
                      "ss://" + base64.urlsafe_b64encode(b"2022-blake3-aes-128-gcm:abc").decode().rstrip("=") + f"@{ABROAD}:4435#only%20refused%20at%20start"])
def hostile(cred):
    """links the core would load and then crash, hang or eat the memory with; the panel leaves them out or cleans them"""
    def link(name, **q): return f"vless://{cred}@{ABROAD}:4431?" + urllib.parse.urlencode({"security": "none", "encryption": CLIENT_KEY, **{k: v if isinstance(v, str) else json.dumps(v) for k, v in q.items()}}) + "#" + name
    down = lambda **x: {"downloadSettings": {"address": ABROAD, "port": 4431, **x}}
    return [link("a", type="xhttp", extra={"xPaddingBytes": "1-2147483647"}), link("b", type="xhttp", extra=down(xhttpSettings={"sessionIDTable": "hex", "sessionIDLength": "1-2147483647"})),
            link("c", type="xhttp", extra=down(method="grpc")), link("d", type="xhttp", extra=down(xhttpSettings={"scMaxEachPostBytes": -1})), link("e", security="reality", pbk=CLIENT_KEY[-43:], sni="a", fp="chrome", spx="/?p=1-9000000000"),
            link("f", type="kcp", fm={"udp": [{"type": "udphop", "settings": {"mode": "intervalRemote", "remotePorts": 4294967295}}]}), link("g", type="kcp", fm={"udp": [{"type": "noise", "settings": {"Script": "while true do end"}}]}),
            link("h", type="kcp", fm={"udp": [{"type": "noise", "settings": {"noise": [{"type": "array", "rand": "1-2147483647"}]}}]}), link("i", type="tcp", fm={"tcp": [{"type": "fragment", "settings": {"packets": "1-9", "lengths": [-5, 9]}}]})]
def exit_info(): return t.call("/panel/xray/exits")["obj"]["subs"][0]
def until(name, want, get, limit):
    begin = time.time()
    while (got := get()) != want and time.time() - begin < limit: time.sleep(0.5)
    t.check(f"{name} ({time.time() - begin:.0f} s)", got, want)

def main():
    panel = t.start(); check = t.check
    cred, ali, de = str(uuid.uuid4()), str(uuid.uuid4()), t.exit_id("germany")
    abroad(("vless", "ss", "vmess"), cred)
    def setup(x):
        x["outbounds"] = [t.free("direct", 9003)] + [o for o in x["outbounds"] if o["tag"] != "direct"]
        x["exits"] = [{"id": de, "tag": "germany", "name": "Germany", "source": {"url": f"http://{ABROAD}:8088/s", "hours": 1}}]
        x["routing"]["balancers"] = [{"tag": "germany", "selector": ["blocked"]}]
        x["routing"]["rules"].append({"type": "field", "port": "7000", "balancerTag": "germany"})
    t.template(setup)
    x = json.loads(t.call("/panel/xray/", {})["obj"]); t.call("/panel/xray/update", {"xraySetting": json.dumps(x["xraySetting"]) if not isinstance(x["xraySetting"], str) else x["xraySetting"], "outboundTestUrl": "http://1.2.3.4/"})
    vl = t.inbound("vless", 2443, [t.user("ali", ali, [de])])
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    pid = t.core(); base, germany = t.Link("vless", 2443, ali), t.Link("vless", 2443, t.secret("vless", ali, de))
    check("an exit without configurations blocks", base.way() + germany.way() + base.way(7000), "D--")
    check("empty answer reported", t.call("/panel/xray/exits/refresh", {"id": de}, ok=False)["success"], False)
    answer["body"] = base64.b64encode(links(cred).encode()).decode()
    t.call("/panel/xray/exits/refresh", {"id": de}); time.sleep(1)
    check("members, without private and unknown ones", [m["name"] for m in exit_info()["members"]], ["de vless", "de ss", "de vmess"]); check("the rest is counted", exit_info()["skipped"], 3)
    check("first member carries", germany.way() + base.way(7000) + base.way(), "11D")
    check("no restart", t.core(), pid)
    good, begin = answer["body"], time.time(); answer["body"] = "\n".join(hostile(cred)) + "\n" + links(cred)
    t.call("/panel/xray/exits/refresh", {"id": de}); check("hostile links do not hold up a refresh", time.time() - begin < 15, True)
    for m in exit_info()["members"]: t.call("/panel/xray/exits/choose", {"id": de, "key": m["key"]}); germany.way() # dial them all
    check("nor touch the core", (t.core(), base.way()), (pid, "D")); t.call("/panel/xray/exits/choose", {"id": de})
    answer["body"] = good; t.call("/panel/xray/exits/refresh", {"id": de}); check("the usual list again", len(exit_info()["members"]), 3)
    until("all measured", [True] * 3, lambda: [m["alive"] for m in exit_info()["members"]], 40)
    check("the panel stores no member", ABROAD + ":4431" in t.call("/panel/xray/", {})["obj"], False)

    abroad(("ss", "vmess"), cred)
    until("dead member replaced", True, lambda: germany.way() in "23", 45)
    check("still no restart", t.core(), pid)
    abroad(("vless", "ss", "vmess"), cred)
    for body, code in (("", 200), ("<html>", 200), (answer["body"], 500), ("vless://broken", 200)):
        good = answer["body"]; answer.update(code=code, body=body); t.call("/panel/xray/exits/refresh", {"id": de}, ok=False); answer.update(code=200, body=good)
    check("a broken subscription keeps the last good list", (len(exit_info()["members"]), exit_info()["error"] != ""), (3, True))
    seen = t.call("/panel/xray/exits")["obj"]; check("who uses it", seen["users"].get(de), {"count": 1, "clients": ["ali"]}); check("its id", [e["id"] for e in seen["exits"] if e["tag"] == "germany"], [de])
    check("look at a link before adding it", t.call("/panel/xray/exits/check", {"url": f"http://{ABROAD}:8088/s"})["obj"], {"usable": 3, "skipped": 3})
    key = next(m["key"] for m in exit_info()["members"] if m["name"] == "de vmess")
    t.call("/panel/xray/exits/choose", {"id": de, "key": key}); check("pinned by hand", (germany.way(), exit_info()["pinned"]), ("3", True))
    new = str(uuid.uuid4()); abroad(("vless", "ss", "vmess"), new); answer["body"] = links(new)
    check("old credentials no longer work", germany.way(), "-")
    t.call("/panel/xray/exits/refresh", {"id": de}); time.sleep(1)
    check("new credentials, same member", germany.way(), "3")
    # a long list is replaced again and again under traffic: it may fail, but never leave by the default way
    third = str(uuid.uuid4()); abroad(("vless", "ss", "vmess"), new, third); time.sleep(1); seen, busy = [], [True]
    def watch():
        while busy: seen.append(germany.way())
    watchers = [threading.Thread(target=watch) for _ in range(8)]
    for w in watchers: w.start()
    for i in range(12): c = (third, new)[i % 2]; answer["body"] = links(c) + "".join(f"\nvless://{c}@{ABROAD}:{5000 + n}?type=tcp&security=none&encryption={CLIENT_KEY}#{n}" for n in range(90)); t.call("/panel/xray/exits/refresh", {"id": de}); time.sleep(0.2)
    busy.clear()
    for w in watchers: w.join()
    check(f"never the default way while a member is replaced ({len(seen)} requests, {seen.count('D')} leaked)", "D" in seen, False)
    t.call("/panel/xray/exits/choose", {"id": de}); check("free again", exit_info()["pinned"], False)
    check("no restart in all of this", t.core(), pid)
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(3); check("choice survives a restart", germany.way(), "3")
    # another address, saved but not applied: the panel looks once a minute and must leave the exit in use alone
    t.template(lambda x: x["exits"][0]["source"].update(url=f"http://{ABROAD}:8088/other")); time.sleep(63)
    check("an address that is not applied changes nothing", germany.way(), "3")
    t.call("/panel/xray/applyLive", {}); t.call("/panel/xray/exits/refresh", {"id": de}); check("applied and downloaded: it carries again", lambda: germany.way() in "123", True)
    abroad((), new); time.sleep(20); check("everything abroad is down: blocked, not direct", germany.way(), "-")
    for p in t.clients: p.kill()
    panel.terminate(); print("panel log:", *[l for l in open("/tmp/panel.log") if re.search("panic|ERROR|exit ", l)][-8:]); print("FAILED: " + ", ".join(t.FAILED) if t.FAILED else "all passed"); sys.exit(bool(t.FAILED))
if __name__ == "__main__": main()
