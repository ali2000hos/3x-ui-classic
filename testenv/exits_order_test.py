#!/usr/bin/env python3
"""A group that uses the first of its list that works. Real panel, real Xray. Runs like
exits_test.py. Going back to an earlier one takes minutes and is tested in exit_select_test.go."""
import json, re, sys, time, uuid
import exits_test as t

t.fragile(9011, "A"); t.fragile(9012, "B")
def info(): return t.call("/panel/xray/exits")["obj"]["subs"][0]
def config():
    x = json.loads(t.call("/panel/xray/", {})["obj"])["xraySetting"]
    return json.loads(x) if isinstance(x, str) else x

def main():
    panel, gid, ali, check = t.start(), "0a1b2c3d", str(uuid.uuid4()), t.check
    def order(*tags): return {"tags": list(tags), "ordered": True}
    def setup(x):
        x["outbounds"] = [t.free("direct", 9003), t.free("de", 9011), t.free("nl", 9012)] + [o for o in x["outbounds"] if o["tag"] != "direct"]
        x["exits"] = [{"id": gid, "tag": "line", "name": "Line", "source": order("nl", "de", "direct")}]
        x["routing"]["balancers"] = [{"tag": "line", "selector": ["blocked"]}]
        x["routing"]["rules"] += [{"type": "field", "ruleTag": "~default", "network": "tcp,udp", "balancerTag": "line"}]
    t.template(setup); x = config()
    t.call("/panel/xray/update", {"xraySetting": json.dumps(x), "outboundTestUrl": "http://1.2.3.4/"})
    t.inbound("vless", 2443, [t.user("ali", ali, [gid])])
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    pid = t.core(); base, line = t.Link("vless", 2443, ali), t.Link("vless", 2443, t.secret("vless", ali, gid))
    both = lambda: line.way() + base.way()
    check("the first of the list, not of the outbounds, also as the default", both(), "BB")
    check("the order is shown and kept", ([m["name"] for m in info()["members"]], config()["exits"][0]["source"]), (["nl", "de", "direct"], order("nl", "de", "direct")))
    t.until("all are measured", [True] * 3, lambda: [m["alive"] for m in info()["members"]], 40)
    t.delay["A"] = 2.5; t.alive["B"] = False; t.until("the first goes down: the second, though the last answers much sooner", "AA", both, 60); t.delay["A"] = 0
    t.alive["A"] = False; t.until("the second too: the last, this server", "DD", both, 45)
    t.alive["A"] = t.alive["B"] = True;
    t.call("/panel/xray/exits/choose", {"id": gid, "key": t.exit_id("de")}); check("chosen by hand", both(), "AA")
    t.alive["A"] = False; time.sleep(30); check("then it stays, even when it is down", both(), "--")
    t.call("/panel/xray/exits/choose", {"id": gid}); t.until("free again: the first that works", "BB", both, 45)
    check("no restart in all this", t.core(), pid)
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(3); check("after a restart", both(), "BB")
    for p in t.clients: p.kill()
    panel.terminate(); print("panel log:", *[l for l in open("/tmp/panel.log") if re.search("panic|ERROR|exit ", l)][-8:]); print("FAILED: " + ", ".join(t.FAILED) if t.FAILED else "all passed"); sys.exit(bool(t.FAILED))
main()
