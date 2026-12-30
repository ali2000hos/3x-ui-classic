"""Run in a disposable Linux container with --network none and a verified /gost."""
import concurrent.futures
import json
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import threading
import time

if not __debug__ or any(line.split()[0] != 'lo' for line in Path('/proc/net/route').read_text().splitlines()[1:]):
    raise SystemExit('requires isolated network')
host = '127.0.0.1'
users = {key: secrets.token_hex(8) for key in ('alice','bob')}
payload = secrets.token_bytes(128*1024)


class Sink(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request.makefile('rb') as f:
            if f.read(1) == b'd':
                self.request.sendall(payload)
            else:
                assert f.read(len(payload)) == payload
                self.request.sendall(b'ok')


def connect(name, password):
    sock = socket.create_connection((host, 31201), timeout=12)
    sock.sendall(b'\x05\x01\x02')
    assert sock.recv(2,socket.MSG_WAITALL) == b'\x05\x02'
    sock.sendall(bytes([1,len(name)])+name.encode()+bytes([len(password)])+password.encode())
    if sock.recv(2,socket.MSG_WAITALL) != b'\x01\x00':
        sock.close()
        return None
    sock.sendall(b'\x05\x01\x00\x01'+socket.inet_aton(host)+port.to_bytes(2,'big'))
    assert sock.recv(10,socket.MSG_WAITALL)[:2] == b'\x05\x00'
    return sock


def transfer(who, download):
    start = time.monotonic()
    with connect(who, users[who]) as sock:
        sock.sendall(b'd' if download else b'u'+payload)
        expected = payload if download else b'ok'
        with sock.makefile("rb") as f:
            assert f.read(len(expected)) == expected
    return time.monotonic()-start


def trial(rule, count, download):
    config = dict(authers=[dict(name='users',auths=[dict(username=k,password=v) for k,v in users.items()])],
                  limiters=[dict(name='limit',limits=[rule])],
                  services=[dict(name='test',addr=host+':31201',limiter='limit',handler=dict(type='socks5',auther='users'),listener=dict(type='tcp'))])
    path = Path('gost.json')
    path.write_text(json.dumps(config))
    with subprocess.Popen(['/gost','-C',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as p:
        try:
            time.sleep(.4)
            assert p.poll() is None
            assert connect('alice','wrong') is None
            start = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
                timings = list(pool.map(lambda n: transfer(('alice','bob')[n%2],download),range(count)))
            elapsed = time.monotonic()-start
            rss = next(line for line in Path(f'/proc/{p.pid}/status').read_text().splitlines() if line.startswith('VmHWM'))
            cpu = sum(map(int,Path(f'/proc/{p.pid}/stat').read_text().split()[13:15]))
            print(rule, count, 'down' if download else 'up', 'seconds', round(elapsed,3), 'first two', [round(n,3) for n in timings[:2]],rss,'CPU ticks',cpu)
            return elapsed
        finally:
            p.terminate()
            path.unlink()


socketserver.ThreadingTCPServer.request_queue_size = 128
with socketserver.ThreadingTCPServer((host,0),Sink) as echo:
    port = echo.server_address[1]
    threading.Thread(target=echo.serve_forever,daemon=True).start()
    for down in [False,True]:
        # A username as a traffic key does not throttle the authenticated client.
        assert trial('alice 32KiB 32KiB',2,down)<3
        assert trial('$ 0KiB 64KiB' if down else '$ 64KiB 0KiB',2,down)>2
        trial('alice 32KiB 32KiB',32,down)
