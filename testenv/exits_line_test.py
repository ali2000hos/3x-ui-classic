#!/usr/bin/env python3
"""A subscription as the first of a group with an order: the group stays while the server abroad
has anything that works. Runs like exits_sub_test.py."""
import json, re, sys, time, uuid
import exits_test as t, exits_sub_test as s

t.fragile(9012, "B")
def subs(): return {e["tag"]: e for e in t.call("/panel/xray/exits")["obj"]["subs"]}
def active(tag): return [m["name"] for m in subs()[tag]["members"] if m["active"]]

def main():
    panel, check = t.start(), t.check
    cred, ali, line_id, de = str(uuid.uuid4()), str(uuid.uuid4()), "0a1b2c3d", t.exit_id("germany")
    s.abroad(("vless", "ss", "vmess"), cred); s.answer["body"] = s.links(cred)
    def setup(x):
        x["outbounds"] = [t.free("direct", 9003), t.free("nl", 9012), t.free("new", 9019)] + [o for o in x["outbounds"] if o["tag"] != "direct"]
        x["exits"] = [{"id": line_id, "tag": "line", "name": "Line", "source": {"tags": ["germany", "nl", "direct"], "ordered": True}},
                      {"id": de, "tag": "germany", "name": "Germany", "source": {"url": f"http://{s.ABROAD}:8088/s", "hours": 1}}]
        x["routing"]["balancers"] = [{"tag": k, "selector": ["blocked"]} for k in ("line", "germany")]
        x["routing"]["rules"] += [{"type": "field", "ruleTag": "~default", "network": "tcp,udp", "balancerTag": "line"}]
    t.template(setup)
    x = json.loads(t.call("/panel/xray/", {})["obj"])["xraySetting"]; t.call("/panel/xray/update", {"xraySetting": x if isinstance(x, str) else json.dumps(x), "outboundTestUrl": "http://1.2.3.4/"})
    t.inbound("vless", 2443, [t.user("ali", ali, [line_id])])
    t.call("/panel/xray/exits/refresh", {"id": de}); t.call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    pid = t.core(); base, line = t.Link("vless", 2443, ali), t.Link("vless", 2443, t.secret("vless", ali, line_id))
    both = lambda: line.way() + base.way()
    check("the subscription carries, for the link and as the default", both(), "11")
    t.until("all are measured", [True] * 3, lambda: [m["alive"] for m in subs()["line"]["members"]], 40)
    new = str(uuid.uuid4()); s.abroad(("vless", "ss", "vmess"), new); s.answer["body"] = s.links(new)
    t.call("/panel/xray/exits/refresh", {"id": de}); time.sleep(1); check("another list from the same server", both(), "11")
    s.abroad(("ss", "vmess"), new); t.until("its configuration goes down: another one of the same server", True, lambda: set(both()) <= set("23"), 50)
    check("the group did not leave", active("line"), ["germany"])
    key = next(m["key"] for m in subs()["germany"]["members"] if m["name"] == "de vmess"); t.call("/panel/xray/exits/choose", {"id": de, "key": key})
    check("a choice by hand in the subscription counts in the group", both(), "33"); t.call("/panel/xray/exits/choose", {"id": de})
    # somebody nobody has tried comes first: nobody is moved to it
    t.template(lambda x: x["exits"][0]["source"].update(tags=["new", "germany", "nl", "direct"])); t.call("/panel/xray/applyLive", {})
    check("a new beginning that does not work moves nobody", both(), "33"); time.sleep(26); check("later neither", both(), "33")
    s.abroad((), new); t.until("the whole server goes down: the next exit", "BB", both, 80)
    check("no restart in all this", t.core(), pid)
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(3); check("after a restart", both(), "BB")
    for p in t.clients: p.kill()
    panel.terminate(); print("panel log:", *[l for l in open("/tmp/panel.log") if re.search("panic|ERROR|exit ", l)][-8:]); print("FAILED: " + ", ".join(t.FAILED) if t.FAILED else "all passed"); sys.exit(bool(t.FAILED))
main()
