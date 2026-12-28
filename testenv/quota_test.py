#!/usr/bin/env python3
"""A client that used up its quota must come back after a traffic reset.

    python3 testenv/quota_test.py
"""
import json, subprocess, time

exec(open(__file__.rsplit("/", 1)[0] + "/tab_test.py").read().split('\n{"prepare"')[0])

prepare()
a = Panel(2101)
inbound = a.call("/panel/api/inbounds/list")[0]
pin = pin_of(json.loads(inbound["streamSettings"])["tlsSettings"]["certificates"][0])
client = {"id": USER, "email": "user1", "enable": True, "subId": "u", "totalGB": 2000}
a.call(f"/panel/api/inbounds/updateClient/{USER}", {"id": inbound["id"], "settings": json.dumps({"clients": [client]})})
user_client(1081, USER, pin)
time.sleep(3)
for _ in range(30):
    get(1081)
time.sleep(25)
got = get(1081)
check("used-up client is cut off", got == "FAILED", got)
a.call(f"/panel/api/inbounds/{inbound['id']}/resetClientTraffic/user1", {})
time.sleep(35)
got = get(1081)
check("after a reset the client works", got == A, got)
a.restart()
got = get(1081)
check("and still works after the config is generated again", got == A, got)
print(f"{len(failed)} failed")
