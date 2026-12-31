#!/usr/bin/env python3
"""From an older panel to this one, to the older one again and back, on one database.
exits_upgrade_test.py <dir with x-ui and bin/> <x-ui of the older version>"""
import json, os, re, shutil, subprocess, sys, time, urllib.request, uuid
import exits_test as t

panel, check, S = None, t.check, "/usr/local/x-ui/bin/config.json"
def run(binary):
    global panel
    if panel: panel.terminate(); panel.wait(20); time.sleep(1)
    shutil.copy(binary, "/tmp/new"); os.replace("/tmp/new", t.APP + "/x-ui")
    panel = subprocess.Popen([t.APP + "/x-ui"], cwd=t.APP, stdout=open("/tmp/panel.log", "a"), stderr=subprocess.STDOUT)
    time.sleep(1); t.login(); time.sleep(3)
def config():
    """what the core gets, without the ports and names that are new at every start"""
    c = json.load(open(S)); c.pop("api", None); return json.loads(re.sub(r'"(listen|port)": ?("[^"]*(sock|@)[^"]*"|6\d{4})', '"x": 0', json.dumps(c, sort_keys=True)))
def links(who): return urllib.request.urlopen("http://127.0.0.1:2096/sub/" + who, timeout=9).read()

def main():
    global panel
    new, old = sys.argv[1] + "/x-ui", sys.argv[2]
    panel = t.start(); panel.terminate(); panel.wait(20)
    for f in ("/etc/x-ui/x-ui.db", "/etc/x-ui/x-ui.db-wal", "/etc/x-ui/x-ui.db-shm"):
        if os.path.exists(f): os.remove(f)
    panel = None; os.environ.update(XUI_INIT_USERNAME="labadmin", XUI_INIT_PASSWORD="labpass-only-local"); run(old)
    ali, bob, gid = str(uuid.uuid4()), str(uuid.uuid4()), "0a1b2c3d"
    t.inbound("vless", 2444, [{k: v for k, v in t.user("tunnel", str(uuid.uuid4()), reverse={"tag": "portal"}).items() if k != "exits"}])
    vless = t.inbound("vless", 2443, [{k: v for k, v in t.user(n, i).items() if k != "exits"} for n, i in (("ali", ali), ("bob", bob))])
    def before(x):
        x["api"]["services"] = [s for s in x["api"]["services"] if s != "RoutingService"] # saved before rules could change live
        x["outbounds"] = [t.free("direct", 9003), t.free("nord", 9001), t.free("warp", 9002)] + [o for o in x["outbounds"] if o["tag"] != "direct"]
        x["routing"]["balancers"] = [{"tag": "lb", "selector": ["nord"], "strategy": {"type": "random"}}]
        x["routing"]["rules"] += [{"type": "field", "port": "7000", "balancerTag": "lb"}, {"type": "field", "port": "7001", "outboundTag": "warp"}, {"type": "field", "port": "6666", "outboundTag": "blocked"}]
    t.template(before); t.call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    base = t.Link("vless", 2443, ali); ways = lambda: base.way() + base.way(7000) + base.way(7001) + base.way(6666)
    check("the older panel works", ways(), "DAB-"); was = config(), links("subali")

    run(new); check("after the upgrade: the same way for everything", ways, "DAB-")
    check("the core gets exactly the same", config(), was[0]); check("the links are the same", links("subali"), was[1])
    def use(x):
        x["exits"] = [{"id": gid, "tag": "best", "name": "Best", "source": {"tags": ["nord", "warp"]}}]
        x["routing"]["balancers"].append({"tag": "best", "selector": ["blocked"]})
        x["routing"]["rules"].append({"type": "field", "port": "7002", "balancerTag": "best"})
    pid = t.core(); t.template(use); t.call("/panel/xray/applyLive", {}); t.update(vless, ali, t.user("ali", ali, [gid], geo=[{"match": ["1.2.3.4"], "exit": gid}]))
    best = t.Link("vless", 2443, t.secret("vless", ali, gid)); check("the destination works, and the user's own place", lambda: best.way() + base.way(7002) + base.way(), "AAA")
    check("no restart, also with a template of an old panel", t.core(), pid)
    plain = t.Link("vless", 2443, bob); check("nobody else is touched", plain.way() + plain.way(7000) + plain.way(7001), "DAB")

    run(old); check("back on the older panel: old links work", lambda: base.way() + plain.way() + plain.way(7000) + plain.way(7001), "DDAB")
    check("the destination and its rule are cut, not direct", best.way() + plain.way(7002), "--"); check("and it lists the users", len(links("subali")) > 50, True)
    t.template(lambda x: x["routing"]["rules"].append({"type": "field", "port": "7003", "outboundTag": "warp"})); t.call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    check("a save there works", plain.way(7003) + plain.way(7002), "B-")
    run(new); check("upgraded again: everything is back", lambda: best.way() + base.way(7002) + base.way() + plain.way() + plain.way(7003), "AAADB")
    for p in t.clients: p.kill()
    panel.terminate(); log = open("/tmp/panel.log").read(); check("no panic", "panic" in log, False)
    print("FAILED: " + ", ".join(t.FAILED) if t.FAILED else "all passed"); sys.exit(bool(t.FAILED))
main()
