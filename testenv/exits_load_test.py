#!/usr/bin/env python3
"""500 clients with three destinations each and a subscription of 100 configurations on a
server with 512 MB. Runs like exits_sub_test.py (NET_ADMIN), start it with --memory 512m."""
import http.server, json, re, subprocess, sys, threading, time, uuid
import exits_test as t

ABROAD = "45.67.89.1"
subprocess.run(["ip", "addr", "add", ABROAD + "/32", "dev", "lo"], check=True)
def link(i): return f"vless://{uuid.UUID(int=i)}@{ABROAD}:{5000 + i}?type=ws&path=%2F{i}&security=tls&sni=example.com&encryption=none#server%20{i}"
class Sub(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write("\n".join(link(i) for i in range(130)).encode())
    def log_message(self, *a): pass
threading.Thread(target=http.server.ThreadingHTTPServer((ABROAD, 8088), Sub).serve_forever, daemon=True).start()
def rss(pid): return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid}/status").read()).group(1)) // 1024
def core(): return re.search(r"\d+", t.core()).group()
def took(what, most, f):
    begin = time.time(); out = f(); s = time.time() - begin; print(f"     {what}: {s:.2f} s"); t.check(f"{what} within {most} s", s <= most, True); return out

def main():
    panel, sub, check = t.start(), "0a1b2c3d", t.check
    de, nl = t.exit_id("de"), t.exit_id("nl")
    def setup(x):
        x["outbounds"] = [t.free("direct", 9003), t.free("de", 9001), t.free("nl", 9002)] + [o for o in x["outbounds"] if o["tag"] != "direct"]
        x["exits"] = [{"id": sub, "tag": "far", "name": "Far", "source": {"url": f"http://{ABROAD}:8088/s", "hours": 1}}]
        x["routing"]["balancers"] = [{"tag": "far", "selector": ["blocked"]}]
    ids = [str(uuid.uuid4()) for _ in range(500)]
    plain = [t.user(f"u{i}", c) for i, c in enumerate(ids)]
    ib = t.inbound("vless", 2443, plain)
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(4)
    before = rss(core()); print(f"     without destinations: core {before} MB, panel {rss(panel.pid)} MB")
    t.template(setup)
    took("save 500 clients with three destinations", 20, lambda: t.call(f"/panel/api/inbounds/update/{ib}", {"up": 0, "down": 0, "total": 0, "remark": "v", "enable": "true", "expiryTime": 0, "listen": "127.0.0.1", "port": 2443, "protocol": "vless",
         "settings": json.dumps({"clients": [{**c, "exits": [de, nl, sub]} for c in plain], "decryption": "none"}), "streamSettings": json.dumps({"network": "tcp", "security": "none", "tcpSettings": {}}), "sniffing": "{}"}))
    took("restart of the core", 15, lambda: t.call("/panel/api/server/restartXrayService", {})); time.sleep(3)
    took("download of 130 configurations", 10, lambda: t.call("/panel/xray/exits/refresh", {"id": sub}))
    info = t.call("/panel/xray/exits")["obj"]; check("at most 100 are kept", (len(info["subs"][0]["members"]), info["subs"][0]["skipped"]), (100, 30)); check("who uses it", info["users"][sub]["count"], 500)
    first, last = t.Link("vless", 2443, ids[0]), t.Link("vless", 2443, ids[499]); pid = core()
    a, b = t.Link("vless", 2443, t.secret("vless", ids[0], de)), t.Link("vless", 2443, t.secret("vless", ids[499], nl))
    check("ways", first.way() + last.way() + a.way() + b.way(), "DDAB")
    took("one client changed", 3, lambda: t.call("/panel/api/inbounds/updateClient/" + ids[0], {"id": ib, "settings": json.dumps({"clients": [t.user("u0", ids[0], [nl])]})}))
    time.sleep(1); check("live, without a restart", (a.way(), core()), ("-", pid))
    took("list of the exits", 1, lambda: t.call("/panel/xray/exits"))
    cpu = lambda p: sum(map(int, open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[11:13]))
    c0, p0 = cpu(pid), cpu(panel.pid); time.sleep(25); print(f"     cpu of 25 s with 100 unreachable configurations: core {(cpu(pid) - c0) / 25:.1f} %, panel {(cpu(panel.pid) - p0) / 25:.1f} %")
    used, web = rss(pid), rss(panel.pid); print(f"     memory: core {used} MB (was {before}), panel {web} MB"); check("fits into a small server", used + web < 330, True)
    for p in t.clients: p.kill()
    panel.terminate(); print("panel log:", *[l for l in open("/tmp/panel.log") if re.search("panic|ERROR|need a restart", l)][-8:]); print("FAILED: " + ", ".join(t.FAILED) if t.FAILED else "all passed"); sys.exit(bool(t.FAILED))
main()
