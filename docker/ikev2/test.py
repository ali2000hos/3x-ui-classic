"""Run from the checkout root. Temporary credentials never leave the internal test bridge."""
import os
from pathlib import Path
import secrets
import subprocess as sp
import tempfile
import time


def run(*args, **kwargs):
    return sp.check_output(args, text=True, **kwargs).strip()


project = "ike-lab-" + secrets.token_hex(4)
peer = project + "-peer"
echo = project + "-echo"
compose = ("docker", "compose", "-p", project, "-f", "docker-compose.ikev2.yml", "-f", "-")
network = project + "-net"
override = f"""
services:
  ikev2:
    image: {project}
networks:
  default:
    name: {network}
    external: true
"""


def dc(*args):
    return run(*compose, *args, input=override)


def issue(path, keys):
    user = "test-client"
    password = secrets.token_hex(18)
    for name in ("private", "x509", "x509ca"):
        (path / name).mkdir()
    cert = path / "x509" / "peer.pem"
    key = path / "private" / "peer.pem"
    ca = keys / "ca.pem"
    ext = path / "cert.conf"
    ext.write_text("""[req]
distinguished_name=dn
[dn]
[issuer]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[server]
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:peer.test
""")
    req = ("openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048", "-config", ext)
    run(*req, "-x509", "-extensions", "issuer", "-days", "1", "-subj", "/CN=Test CA",
        "-keyout", path / "issuer.key", "-out", ca, stderr=sp.DEVNULL)
    run(*req, "-subj", "/CN=peer.test", "-keyout", key, "-out", path / "csr", stderr=sp.DEVNULL)
    run("openssl", "x509", "-req", "-in", path / "csr", "-CA", ca, "-CAkey", path / "issuer.key",
        "-set_serial", "7", "-days", "1", "-extfile", ext, "-extensions", "server", "-out", cert)
    (path / "x509ca" / "ca.pem").write_bytes(ca.read_bytes())
    for name, value in (("eap-user", user), ("eap-password", password),
                        ("socks-user", "operator"), ("socks-password", secrets.token_hex(16))):
        (keys / name).write_text(value + "\n")
    (path / "swanctl.conf").write_text("""connections {
 lab {
  version = 2
  pools = test
  send_cert = always
  local {
   auth = pubkey
   certs = peer.pem
   id = @peer.test
  }
  remote {
   auth = eap-mschapv2
   eap_id = %any
  }
  children {
   tunnel {
    local_ts = 0.0.0.0/0
   }
  }
 }
}
pools {
 test {
  addrs = 10.77.1.0/24
 }
}
secrets {
 eap-lab {
  id = test-client
  secret = """ + password + """
 }
}
""")


def test(root):
    keys = root / "keys"
    keys.mkdir()
    issue(root, keys)
    os.environ.update(IKEV2_ID="peer.test", IKEV2_DNS="10.77.0.1",
                      IKEV2_SERVER="192.0.2.2", IKEV2_SECRETS=str(keys),
                      IKEV2_PORT=str(20000 + secrets.randbelow(20000)))
    dc("build")
    run("docker", "network", "create", "--internal", "--subnet", "192.0.2.0/24", network)
    run("docker", "run", "--rm", "-d", "--name", peer, "--network", network, "--ip", "192.0.2.2",
        "--cap-add", "NET_ADMIN", "--entrypoint", "sh", "-v", str(root)+":/test:ro",
        project, "-ec", """ip addr add 10.77.0.1/32 dev lo
/usr/lib/ipsec/charon >/tmp/peer-log 2>&1 &
sleep 1
swanctl --load-all --file /test/swanctl.conf >/tmp/load 2>&1
wait""")
    run("docker", "run", "--rm", "-d", "--name", echo, "--network", "container:"+peer,
        "python:3-alpine", "python", "-c", """
import socket,threading,socketserver
class DNS(socketserver.BaseRequestHandler):
 def handle(self):
  q,conn=self.request
  if self.client_address[0].startswith('10.77.1.') and b'hello' in q:
   conn.sendto(q[:2]+bytes.fromhex('81800001000100000000')+q[12:q.index(b'\\x00',12)+5]+bytes.fromhex('c00c000100010000000100040a4d0001'), self.client_address)
class Echo(socketserver.BaseRequestHandler):
 def handle(self):
  if self.client_address[0].startswith('10.77.1.'):
   self.request.sendall(b'tunnel')
dns=socketserver.UDPServer(('10.77.0.1',53), DNS)
threading.Thread(target=dns.serve_forever,daemon=True).start()
socketserver.TCPServer(('10.77.0.1',8080),Echo).serve_forever()
""")
    time.sleep(2)
    dc("up", "-d", "--no-build")
    cid = dc("ps", "-aq", "ikev2")
    for _ in range(40):
        if sp.call(["docker", "exec", cid, "/gateway", "health"], stderr=sp.DEVNULL) == 0:
            break
        if run("docker", "inspect", "-f", "{{.State.Running}}", cid) != "true":
            break
        time.sleep(1)
    else:
        raise RuntimeError("timeout")
    if run("docker", "inspect", "-f", "{{.State.Running}}", cid) != "true":
        raise RuntimeError(dc("logs", "ikev2"))
    address = run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid)
    run("docker","run","--rm","--network",network,"-v",str(keys/"socks-password")+":/pw:ro",
        "python:3-alpine","python","-c", """
import socket,sys
def connect(pw):
 s=socket.create_connection((sys.argv[1],1080),timeout=4)
 s.sendall(bytes.fromhex('050102'))
 assert s.recv(2)==bytes.fromhex('0502')
 s.sendall(bytes.fromhex('0108')+b'operator'+bytes([len(pw)])+pw)
 return s,s.recv(2)
bad,status=connect(b'wrong')
assert status!=bytes.fromhex('0100')
s,status=connect(open('/pw','rb').read().strip())
assert status==bytes.fromhex('0100')
s.sendall(bytes.fromhex('050100030a')+b'hello.test'+bytes.fromhex('1f90'))
assert s.recv(10)[:2]==bytes.fromhex('0500')
assert s.recv(6)==b'tunnel'
""",address)
    policy = run("docker", "exec", cid, "iptables", "-S", "OUTPUT")
    assert "-P OUTPUT DROP" in policy and "--pol ipsec" in policy
    run("docker", "exec", cid, "swanctl", "--terminate", "--ike", "gateway", stderr=sp.DEVNULL)
    for _ in range(15):
        if run("docker", "inspect", "-f", "{{.State.Running}}", cid) != "true":
            break
        time.sleep(1)
    else:
        raise RuntimeError("gateway did not stop after losing the tunnel")
    print("PASS isolated IKEv2 + authenticated SOCKS + DNS + tunnel loss")


with tempfile.TemporaryDirectory() as tmp:
    try:
        test(Path(tmp).resolve())
    finally:
        if os.getenv("IKEV2_SERVER"):
            dc("down")
        for c in (echo,peer):
            sp.call(["docker","stop","-t","1",c], stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        sp.call(["docker","network","rm",network],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        sp.call(["docker","image","rm",project],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
