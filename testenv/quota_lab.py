"""Run inside an isolated disposable panel container only. See docs/DNSCORES.md."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.cookiejar
import tarfile
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import socketserver
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import uuid

routes = Path('/proc/net/route').read_text().splitlines()[1:]
if not __debug__ or any(row.split()[1] == '00000000' for row in routes) or Path.cwd() != Path('/tmp/dns-quota-lab'):
    raise SystemExit('Requires a fresh disposable internal-network lab')

host = 'http://127.0.0.1:2053/'
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
headers = {'X-Requested-With': 'XMLHttpRequest'}
arch = {'aarch64': 'arm64', 'x86_64': 'amd64'}[platform.machine()]
origin = socket.gethostbyname(socket.gethostname())


def stage(kind, version, file, member=None):
    # The manager verifies the manifest against its pinned release before startup.
    dest = Path('/etc/x-ui/cores/releases') / kind / version
    dest.mkdir(parents=True)
    data = file.read_bytes()
    if member:
        with tarfile.open(file) as archive:
            binary = archive.extractfile(member).read()
    else:
        binary = data
    (dest/'core').write_bytes(binary)
    (dest/'core').chmod(0o700)
    hashes = dict(archive=hashlib.sha256(data).hexdigest(), core=hashlib.sha256(binary).hexdigest())
    (dest/'manifest.json').write_text(json.dumps(hashes))


def api(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(host+'panel/api/'+path, data, headers)
    with op.open(req, timeout=20) as res:
        reply = json.load(res)
    if not reply['success']:
        raise RuntimeError(path, reply.get('msg'))
    return reply['obj']


def core_pid():
    return subprocess.check_output(['pidof', 'xray-linux-'+arch, 'xray-quota-'+arch]).strip()


def switch_build(build):
    path = 'server/xrayBuild'
    req = urllib.request.Request(host+'panel/api/'+path+'/'+build, b'confirmed=true',
                                 {**headers, 'Content-Type': 'application/x-www-form-urlencoded'})
    with op.open(req, timeout=40) as res:
        reply = json.load(res)
    assert reply['success'], reply.get('msg')
    state = api(path)
    assert state['selected'] == build
    if state['running']:
        name = 'xray-quota-' if build == 'quota' else 'xray-linux-'
        assert subprocess.check_output(['pidof', name+arch]).strip() == core_pid()
    return state


def login():
    for _ in range(60):
        try:
            op.open(host, timeout=2).close()
            break
        except OSError:
            time.sleep(1)
    data = urllib.parse.urlencode(dict(username=os.environ['XUI_INIT_USERNAME'],
                                       password=os.environ['XUI_INIT_PASSWORD'])).encode()
    assert json.load(op.open(urllib.request.Request(host+'login', data, headers), timeout=10))['success']
    html = op.open(host+'panel/', timeout=10).read().decode()
    token = re.search(r'name="csrf-token" content="([^"]+)"', html)
    headers.update({'Content-Type': 'application/json', 'X-CSRF-Token': token[1] if token else ''})
    assert not api('inbounds/list') and not api('cores')['Instances']


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(8192):
            self.request.sendall(data)


def transfer(port, user, size):
    sock = socket.create_connection(('127.0.0.1', port), timeout=6)
    try:
        # Use the same isolated subnet as testenv/docker-compose.yml to preserve Xray's private-IP block.
        request = b'\0'+uuid.UUID(user['id']).bytes+b'\0\1'+(31111).to_bytes(2,'big')+b'\x01'+socket.inet_aton(origin)
        data = secrets.token_bytes(size)
        sock.sendall(request+data)
        with sock.makefile('rb') as stream:
            reply = stream.read(size+2)
        if not reply or reply == b'\0\0':
            raise ConnectionError('no payload')
        assert reply == b'\0\0'+data
        return sock
    except BaseException:
        sock.close()
        raise


def ready(port, user):
    deadline = time.monotonic()+35
    while True:
        try:
            transfer(port, user, 32).close()
            return
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def check_control(port, control, callback, family="VLESS"):
    ready(port, control)
    pid = core_pid()
    assert pid.isdigit(), pid
    done = threading.Event()

    def monitor(sock):
        rounds = 0
        with sock.makefile('rb') as stream:
            while True:
                last = done.wait(0.2)
                block = secrets.token_bytes(64)
                sock.sendall(block)
                assert stream.read(len(block)) == block, family+' interrupted the other account'
                rounds += 1
                if last:
                    return rounds

    # A fresh connection could hide a restart. Keep one control flow open across cutoff and reset.
    with transfer(port, control, 32) as sock, ThreadPoolExecutor(max_workers=1) as pool:
        probe = pool.submit(monitor, sock)
        try:
            callback()
        finally:
            done.set()
        rounds = probe.result()
    assert rounds > 1
    assert core_pid() == pid
    print(family, 'PASS continuous control echoes', rounds, 'Xray PID', pid.decode())


def expect_closed(sock):
    sock.settimeout(20)
    try:
        assert sock.recv(1) == b'', 'unexpected data'
    except ConnectionResetError:
        pass


def expect_denied(port, user):
    try:
        transfer(port, user, 64).close()
    except ConnectionError:
        return
    raise AssertionError('depleted account accepted')


def check_limit(family, port, inbound, user, control, immediate=False, fresh=None, restored=None, deny=expect_denied):
    email = user['email']
    path = 'inbounds/getClientTraffics/'+email
    before = api(path)
    assert before['enable'] and before['total'] == 8192
    assert before['up'] == before['down'] == 0
    reset_path = f'inbounds/{inbound}/resetClientTraffic/{email}'
    with transfer(port, user, 2048) as connection, transfer(port, user, 2048) as second:
        start_time = time.monotonic()
        while (stats := api(path))['enable']:
            assert time.monotonic()-start_time < 45, (family, stats['up'], stats['down'])
            time.sleep(0.5)
        print(family, 'disabled after %.1fs' % (time.monotonic()-start_time), stats['up'], stats['down'])
        assert stats['up'] == stats['down'] == 4096
        if immediate:
            # Reset before waiting for the old connection to close.
            api(reset_path, {})
        expect_closed(connection)
        expect_closed(second)
    ready(port, control)
    if not immediate:
        if fresh:
            deny(port, fresh)
        deny(port, user)
        ready(port, control)
        api(reset_path, {})
    reset = api(path)
    assert reset['enable'] and reset['up'] == reset['down'] == 0
    assert reset['total'] == reset['allTime'] == 8192
    ready(port, restored or user)
    print(family, 'PASS immediate reset' if immediate else 'PASS active close, new denial, control, reset, restored transfer')
