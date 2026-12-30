"""Two disposable containers on a private bridge. See docs/GOST.md."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import uuid

lab = Path('/tmp/dns-quota-lab')
loop = '127.0.0.1'


def transfer(port, udp=False):
    data = secrets.token_bytes(1024 if udp else 65536)
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.settimeout(3)
        s.connect((loop, port))
        s.sendall(data)
        got = s.recv(2048) if udp else s.makefile('rb').read(len(data))
        return got == data


def check(port, udp=False, reject=False):
    # A missing local listener must never count as a rejected TLS handshake.
    for _ in range(50):
        try:
            ok = transfer(port, udp)
        except ConnectionRefusedError:
            time.sleep(.1)
            continue
        except (ConnectionResetError, BrokenPipeError):
            ok = False
        if ok:
            assert not reject, 'unexpected transfer'
            return
        if reject:
            return
        time.sleep(.1)
    raise RuntimeError('listener or echo unavailable', port)


def peer():
    from quota_lab import stage
    stage('gost', version, Path('/archive'), 'gost')
    def openssl(*args):
        subprocess.run(['openssl', *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    key = ['-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1']
    openssl('req', '-x509', *key, '-days', '1', '-subj', '/CN=Lab root', '-addext',
            'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-keyout', 'root.key', '-out', 'root.pem')
    openssl('req', '-new', *key, '-subj', '/CN=relay.test', '-keyout', 'peer.key', '-out', 'peer.csr')
    Path('san').write_text('subjectAltName=DNS:relay.test\nextendedKeyUsage=serverAuth\n')
    openssl('x509', '-req', '-in', 'peer.csr', '-CA', 'root.pem', '-CAkey', 'root.key',
            '-CAcreateserial', '-days', '1', '-extfile', 'san', '-out', 'peer.pem')
    tls = dict(type='tls', tls=dict(certFile='peer.pem', keyFile='peer.key'))
    services = []
    for mode, port, metadata in [('tunnel', 8443, {'tunnel.direct': True}),
                                 ('socks5', 8444, {'bind': True, 'notls': True})]:
        handler = dict(type=mode, auth=auth, metadata=metadata)
        services.append(dict(name=mode, addr=':'+str(port), listener=tls, handler=handler))
    Path('peer.json').write_text(json.dumps(dict(services=services)))
    os.execl('/etc/x-ui/cores/releases/gost/'+version+'/core', 'gost', '-C', 'peer.json')


def echo():
    from quota_lab import Echo
    class Packet(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            sock.sendto(data, self.client_address)
    for cls, handler in [(socketserver.ThreadingTCPServer, Echo), (socketserver.UDPServer, Packet)]:
        server = cls((loop, 25000), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Event().wait()


def panel():
    from quota_lab import api, login, stage
    login()
    stage('gost', version, Path('/archive'), 'gost')
    remote = socket.gethostbyname('relay.test')
    assert remote == socket.gethostbyname('wrong.test') and remote != socket.gethostbyname(socket.gethostname())
    context = ssl.create_default_context(cafile='root.pem')
    for port in (8443, 8444):
        with socket.create_connection(('relay.test', port), 3) as sock:
            with context.wrap_socket(sock, server_hostname='relay.test') as secured:
                print(version, port, 'peer certificate verified', secured.version())
    tunnel = str(uuid.uuid4())

    def action(name, op):
        api('cores', dict(Action=op, Instance=dict(Name=name), Confirm=True))

    def start(mode, port, host='relay.test', bad=False):
        opts = dict(mode=mode, peer=host+(':8443' if mode.startswith('tunnel') else ':8444'), **auth)
        if mode.startswith('tunnel'):
            opts['tunnelID'] = tunnel
        if mode != 'tunnel-connect':
            opts['targets'] = loop+':25000'
        if bad:
            opts['password'] = secrets.token_hex(16)
        instance = dict(Kind='gost', Version=version, Name=mode, Port=port, Options=opts)
        preview = api('cores', dict(Action='gostPreview', Instance=instance))
        assert opts['password'] not in preview
        dialer = json.loads(preview)['chains'][0]['hops'][0]['nodes'][0]['dialer']
        assert dialer['type'] == 'tls' and dialer['tls'] == dict(secure=True, serverName=host)
        api('cores', dict(Action='create', Instance=instance, Confirm=True))
        action(mode, 'start')

    def attempt(host='relay.test', bad=False, reject=False):
        start('tunnel-connect', 25102, host, bad)
        check(25102, reject=reject)
        action('tunnel-connect', 'stop')
        action('tunnel-connect', 'delete')

    # Start the backend with the CA installed, then restore the stock bundle
    # for one new client process. The backend keeps its existing TLS session.
    bundle = Path('/etc/ssl/certs/ca-certificates.crt')
    stock = bundle.read_bytes()
    trusted = stock+b'\n'+Path('root.pem').read_bytes()
    bundle.write_bytes(trusted)
    start('tunnel-bind', 25101)
    attempt()
    bundle.write_bytes(stock)
    attempt(reject=True)
    bundle.write_bytes(trusted)
    attempt('wrong.test', reject=True)
    attempt(bad=True, reject=True)
    attempt()
    print(version, 'tunnel TLS 64 KiB echo before/after, unknown CA, wrong SAN and bad password rejected', flush=True)
    start('rtcp', 25103)
    start('rudp', 25104)


def run(image, root, ver):
    def docker(*args, data=None):
        return subprocess.check_output(['docker', *args], input=data).decode().strip()
    arch = docker('image','inspect','--format','{{.Architecture}}',image)
    archive = root/ver/f'gost_{ver}_linux_{arch}.tar.gz'
    source = (Path(__file__).resolve().parents[1]/'coremgr/gost.go').read_text()
    block = source.split('{"'+ver+'", map[string]string{')[1].split('}}')[0]
    expected = re.search('"'+arch+r'":\s+"([0-9a-f]{64})"', block)[1]
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
        raise ValueError('unverified GOST archive')
    net = 'tls23-'+secrets.token_hex(6)
    os.environ.update(XUI_INIT_USERNAME='lab', XUI_INIT_PASSWORD=secrets.token_hex(18))
    common = ['run','-d','--pull=never','--network',net,'--cap-drop','ALL',
              '-v',str(archive)+':/archive:ro','-v',str(Path(__file__).resolve().parent)+':/lab:ro']
    containers = []
    docker('network','create','--internal',net)
    try:
        p = docker(*common,'--network-alias','relay.test','--network-alias','wrong.test',
                   '--entrypoint','sleep',image,'300')
        containers.append(p)
        c = docker(*common,'-e','XUI_INIT_USERNAME','-e','XUI_INIT_PASSWORD',
                   '-e','XUI_ENABLE_FAIL2BAN=false',image)
        containers.append(c)
        password = secrets.token_hex(20).encode()
        def execute(container, role, background=False):
            return docker('exec', *(['-d'] if background else []), '-w',str(lab),container,
                          'python3','-u','/lab/gost_tls.py',role,'v'+ver)
        def wait_for_peer():
            for _ in range(120):
                if docker('exec',p,'sh','-c',f'test -s {lab}/peer.json && echo yes || true'):
                    return
                time.sleep(.25)
            raise RuntimeError('TLS peer failed to start')
        for cid in containers:
            docker('exec','-i',cid,'sh','-ec',f'umask 077; mkdir {lab}; cat >{lab}/pass',data=password)
        execute(p,'peer',True)
        wait_for_peer()
        cert = docker('exec',p,'cat',str(lab/'root.pem'))
        docker('exec','-i',c,'sh','-ec',f'cat >{lab}/root.pem',data=(cert+'\n').encode())
        execute(c,'echo',True)
        print(execute(c,'panel'))
        print(execute(p,'check'))
    finally:
        for cid in containers:
            subprocess.run(['docker','rm','-fv',cid], stdout=subprocess.DEVNULL)
        docker('network','rm',net)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    if Path.cwd() == lab:
        import quota_lab  # enforces isolated network and lab directory
        os.umask(0o077)
        role, version = sys.argv[1:]
        auth = dict(username='lab', password=Path('pass').read_text())
        if role == 'peer':
            peer()
        elif role == 'echo':
            echo()
        elif role == 'panel':
            panel()
        elif role == 'check':
            check(25103)
            check(25104, udp=True)
            print(version,'remote TLS BIND TCP 64 KiB and UDP 1 KiB echo')
    else:
        if len(sys.argv) != 3:
            raise SystemExit('usage: python3 testenv/gost_tls.py PANEL_IMAGE RELEASE_DIRECTORY')
        for release in ['3.3.3','3.3.2']:
            run(sys.argv[1], Path(sys.argv[2]).resolve(), release)
