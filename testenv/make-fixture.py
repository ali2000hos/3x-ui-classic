#!/usr/bin/env python3
"""Fill a fresh local 2.9.1 panel with a legacy reverse setup, for the upgrade test.
Run: see testenv/README.md. Uses the panel's default test login on localhost only."""
import http.cookiejar, json, sys, time, urllib.parse, urllib.request

BASE = sys.argv[1]
assert BASE.startswith("http://127.0.0.1:")
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def post(path, data=None):
    r = json.load(op.open(BASE + path, urllib.parse.urlencode(data or {}).encode()))
    assert r["success"], (path, r["msg"])
    return r["obj"]


post("/login", {"username": "admin", "password": "admin"})
uid = "11111111-1111-4111-8111-111111111111"
post("/panel/api/inbounds/add", {
    "remark": "legacy-reverse", "enable": "true", "port": 10443, "protocol": "vless",
    "settings": json.dumps({"clients": [{"id": uid, "email": "user1", "enable": True}], "decryption": "none"}),
    "streamSettings": json.dumps({"network": "tcp", "security": "none"}),
    "sniffing": json.dumps({"enabled": False}),
})
cfg = json.loads(post("/panel/xray/"))["xraySetting"]
cfg["reverse"] = {"bridges": [{"tag": "bridge-1", "domain": "bridge.reverse.xui"}],
                  "portals": [{"tag": "portal-1", "domain": "portal.reverse.xui"}]}
cfg["outbounds"].append({"tag": "interconn", "protocol": "vmess", "settings": {"vnext": [
    {"address": "a", "port": 10443, "users": [{"id": uid, "security": "auto"}]}]}})
cfg["routing"]["rules"] += [
    {"type": "field", "inboundTag": ["bridge-1"], "domain": ["full:bridge.reverse.xui"], "outboundTag": "interconn"},
    {"type": "field", "inboundTag": ["bridge-1"], "outboundTag": "direct"},
    {"type": "field", "inboundTag": ["inbound-10443"], "domain": ["full:portal.reverse.xui"], "outboundTag": "portal-1"},
    {"type": "field", "inboundTag": ["inbound-10443"], "outboundTag": "portal-1"},
]
post("/panel/xray/update", {"xraySetting": json.dumps(cfg, indent=2)})
post("/panel/api/server/restartXrayService")
time.sleep(3)
x = json.load(op.open(BASE + "/panel/api/server/status"))["obj"]["xray"]
assert x["state"] == "running", x
print("ok: old core runs the legacy reverse config, xray", x["version"])
