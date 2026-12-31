#!/usr/bin/env python3
"""«This server» as an exit, on a server with several addresses, and names for ordinary exits.
exits_server_test.py <dir with x-ui and bin/>, as root with NET_ADMIN. The outbounds come from
the panel's own exits.js through exits_server_test.json (see the run line below), so the test
uses what the form writes:  node -e "$(sed -n 's/^# node: //p' exits_server_test.py)" > file"""
# node: const fs=require('fs'),vm=require('vm');const c=vm.createContext({crypto:require('crypto').webcrypto,TextEncoder});vm.runInContext(fs.readFileSync('web/assets/js/model/exits.js','utf8')+';globalThis.L=ExitList',c);const d=[{tag:'direct',protocol:'freedom',settings:{firewall:[{action:'block',ip:['geoip:private']}]}}];console.log(JSON.stringify(Object.fromEntries(Object.entries({auto:'',four:'4',six:'6',second:'45.9.0.2',vsix:'2a09::2'}).map(([k,v])=>[k,c.L.serverOutbound(d,k,v)]))))
import base64, json, socket, struct, subprocess, sys, threading, time, urllib.parse, urllib.request, uuid
import exits_test as t

def sh(c): subprocess.run(c, shell=True, check=True)
sh("ip link add d0 type dummy && ip link set d0 up")
for a in ("45.9.0.1/24", "45.9.0.2/24", "45.9.0.9/24"): sh(f"ip addr add {a} dev d0")
for a in ("2a09::1/64", "2a09::2/64", "2a09::9/64"): sh(f"ip -6 addr add {a} dev d0 nodad")
open("/etc/hosts", "a").write("45.9.0.9 both.test\n2a09::9 both.test\n45.9.0.9 only4.test\n10.9.9.9 inside.test\n")

# answers with the address the traffic came from
def serve(family, address):
    s = socket.socket(family, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((address, 7777)); s.listen(64)
    u = socket.socket(family, socket.SOCK_DGRAM); u.bind((address, 7777))
    def tcp():
        while True: c, a = s.accept(); c.sendall(a[0].encode().ljust(40)); c.close()
    def udp():
        while True: _, a = u.recvfrom(2048); u.sendto(a[0].encode(), a)
    for f in (tcp, udp): threading.Thread(target=f, daemon=True).start()
serve(socket.AF_INET, "45.9.0.9"); serve(socket.AF_INET6, "2a09::9")

def address(host):
    try: return b"\1" + socket.inet_aton(host)
    except OSError: pass
    try: return b"\4" + socket.inet_pton(socket.AF_INET6, host)
    except OSError: return b"\3" + bytes([len(host)]) + host.encode()
def seen(link, host):
    try:
        s = socket.create_connection(("127.0.0.1", link.port), 3); s.sendall(b"\5\1\0"); t.rx(s, 2)
        s.sendall(b"\5\1\0" + address(host) + struct.pack(">H", 7777)); r = t.rx(s, 4); t.rx(s, {1: 4, 4: 16}[r[3]] + 2)
        s.settimeout(3); s.sendall(b"x"); return t.rx(s, 40).decode().strip()
    except OSError: return "-"
def seen_udp(link, host):
    try:
        s, p = t.socks(link.port, 3, 0); u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(3)
        u.sendto(b"\0\0\0" + address(host) + struct.pack(">H", 7777) + b"x", ("127.0.0.1", p)); d = u.recv(2048)
        return d[{1: 10, 4: 22, 3: 7 + d[4]}[d[3]]:].decode()
    except OSError: return "-"

def main():
    made = json.load(open(sys.argv[2])); check = t.check; panel = t.start()
    ids = {k: f"0a0b0c0{i}" for i, k in enumerate(made)}; direct = t.exit_id("direct")
    ali = str(uuid.uuid4()); ib = t.inbound("vless", 2443, [t.user("ali", ali)])
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(3); pid = t.core()
    got = t.call("/panel/xray/exits")["obj"]["addresses"]
    check("the addresses offered", [a for a in got if a[:4] in ("45.9", "2a09")], ["2a09::1", "2a09::2", "2a09::9", "45.9.0.1", "45.9.0.2", "45.9.0.9"])
    check("no loopback or link-local address", [a for a in got if a.startswith(("127.", "::1", "fe80"))], [])
    t.update(ib, ali, t.user("ali", ali, [direct]))
    link = {"direct": t.Link("vless", 2443, t.secret("vless", ali, direct))}
    check("direct is ticked and works", lambda: seen(link["direct"], "45.9.0.9"), "45.9.0.1")

    def add(x):
        x["outbounds"] += made.values()
        x["exits"] = [{"id": ids[k], "tag": k, "name": "آلمان " + k} for k in made] + [{"id": direct, "tag": "direct", "name": "همین‌جا"}]
    t.template(add); t.call("/panel/xray/applyLive", {})
    t.update(ib, ali, t.user("ali", ali, [direct, *ids.values()]))
    for k in made: link[k] = t.Link("vless", 2443, t.secret("vless", ali, ids[k]))
    check("applied without a restart", t.core(), pid)
    sub = lambda: urllib.parse.unquote(base64.b64decode(urllib.request.urlopen("http://127.0.0.1:2096/sub/subali", timeout=9).read()).decode())
    names = lambda text: sorted(l.split("#")[1].split(" · ")[0] for l in text.split("\n") if "#" in l)
    check("the names in the subscription", names(sub()), sorted(["همین‌جا", *("آلمان " + k for k in made)]))
    check("direct keeps its users under its new name", seen(link["direct"], "45.9.0.9"), "45.9.0.1")
    check("automatic", seen(link["auto"], "45.9.0.9") != "-" and seen(link["auto"], "2a09::9") != "-", True)
    check("the second IPv4 address: TCP, UDP, a name", [seen(link["second"], "45.9.0.9"), seen_udp(link["second"], "45.9.0.9"), seen(link["second"], "both.test")], ["45.9.0.2"] * 3)
    check("the second IPv4 address: a name over UDP", seen_udp(link["second"], "both.test"), "45.9.0.2")
    check("the second IPv6 address: TCP, UDP, a name", [seen(link["vsix"], "2a09::9"), seen_udp(link["vsix"], "2a09::9"), seen(link["vsix"], "both.test")], ["2a09::2"] * 3)
    check("an address never uses the other kind", [seen(link["second"], "2a09::9"), seen(link["vsix"], "45.9.0.9"), seen(link["vsix"], "only4.test")], ["-"] * 3)
    check("names only with IPv4", {":" in seen(link["four"], "both.test") for _ in range(8)}, {False})
    check("names only with IPv6", {":" in seen(link["six"], "both.test") for _ in range(8)} | {seen(link["six"], "only4.test") == "-"}, {True})
    sh("ip addr add 10.9.9.9/24 dev d0"); serve(socket.AF_INET, "10.9.9.9")
    check("the inside of the server stays closed", [seen(link[k], h) for k in ("auto", "second", "direct") for h in ("10.9.9.9", "inside.test")], ["-"] * 6)

    t.template(lambda x: x["exits"][0].update(name="Germany"))
    check("a new name needs nothing applied", ("Germany" in names(sub()), t.core()), (True, pid))
    t.call("/panel/api/server/restartXrayService", {}); time.sleep(3)
    check("the same after a restart", [seen(link["second"], "45.9.0.9"), seen(link["direct"], "45.9.0.9") != "-"], ["45.9.0.2", True])
    t.template(lambda x: x.update(outbounds=[o for o in x["outbounds"] if o["tag"] != "second"])); t.call("/panel/xray/applyLive", {})
    check("a deleted one is cut, not direct", lambda: seen(link["second"], "45.9.0.9"), "-"); check("and gone from the subscription", "آلمان second" in names(sub()), False)
    for p in t.clients: p.kill()
    panel.terminate(); check("no panic", "panic" in open("/tmp/panel.log").read(), False)
    print("FAILED: " + ", ".join(t.FAILED) if t.FAILED else "all passed"); sys.exit(bool(t.FAILED))
main()
