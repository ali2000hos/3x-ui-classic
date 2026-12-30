"""TUIC v5 through the native listener and Xray relay, in a disposable panel lab."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import secrets
import socket
import socketserver
import subprocess
import threading
import time
import uuid

from quota_lab import Echo, api, arch, expect_closed, login, origin
from quota_udp import DatagramEcho


def client(user, port):
    local = dict(type='direct', listen='127.0.0.1', listen_port=port,
                 override_address=origin, override_port=31111)
    remote = dict(type='tuic', server='127.0.0.1', server_port=31001,
                  uuid=user['id'], password=user['password'], udp_relay_mode='native',
                  tls=dict(enabled=True, server_name='quota.test', alpn=['h3'], certificate_path='cert.pem'))
    config = dict(log=dict(level='fatal'), inbounds=[local], outbounds=[remote])
    proc = subprocess.Popen(['/s/sing-box', 'run', '-c', 'stdin'], stdin=subprocess.PIPE)
    proc.stdin.write(json.dumps(config).encode())
    proc.stdin.close()
    return proc


def tcp(sock, size=32):
    data = secrets.token_bytes(size)
    sock.sendall(data)
    with sock.makefile('rb') as stream:
        assert stream.read(len(data)) == data


def udp(sock, size=32):
    data = secrets.token_bytes(size)
    sock.send(data)
    assert sock.recv(2048) == data
    return echo.arrivals[data]


def sessions():
    return {r['Email']: r['ID'] for r in api('inbounds/activity')['Rows'] if r['Protocol'] == 'tuic'}


def datagram(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect(('127.0.0.1', port))
    sock.settimeout(3)
    return sock


login()
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                '-keyout', 'key.pem', '-out', 'cert.pem', '-nodes', '-days', '1', '-subj', '/CN=quota.test',
                '-addext', 'subjectAltName=DNS:quota.test'], check=True)
users = [dict(id=str(uuid.uuid4()), password=secrets.token_urlsafe(24), email=email, enable=True,
              totalGB=quota, subId=secrets.token_hex(8)) for email, quota in [('limited', 8192), ('control', 0)]]
settings = dict(certificate=Path('cert.pem').read_text(), private_key=Path('key.pem').read_text(),
                alpn=['h3'], clients=users)
inbound = api('inbounds/add', dict(enable=True, listen='127.0.0.1', port=31001, protocol='tuic',
              remark='tuic quota', settings=json.dumps(settings), sniffing='{"enabled":false}', streamSettings='{}'))['id']
with ExitStack() as stack:
    for port, user in enumerate(users, 32001):
        proc = stack.enter_context(client(user, port))
        stack.callback(proc.terminate)
    echo = stack.enter_context(socketserver.UDPServer((origin, 31111), DatagramEcho))
    echo.arrivals = {}
    for server in [echo, stack.enter_context(socketserver.ThreadingTCPServer((origin, 31111), Echo))]:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
    deadline = time.monotonic() + 35
    while inbound in (api('inbounds/activity')['Unavailable'] or []):
        assert time.monotonic() < deadline, 'TUIC unavailable'
        time.sleep(0.5)
    time.sleep(1)
    pid = subprocess.check_output(['pidof', 'xray-linux-'+arch]).strip()
    assert pid.isdigit()

    def connect(port):
        return stack.enter_context(socket.create_connection(('127.0.0.1', port), timeout=4))

    other, limited = connect(32002), connect(32001)
    other_udp = stack.enter_context(datagram(32002))
    limited_udp = stack.enter_context(datagram(32001))
    tcp(other)
    source = udp(other_udp)
    tcp(limited, 3072)
    udp(limited_udp, 1024)
    before = sessions()
    assert set(before) == {'limited', 'control'}

    # Keep both control paths busy while the other account times out or reauthenticates.
    done = threading.Event()

    def monitor():
        rounds = 0
        while not done.wait(0.2):
            tcp(other)
            assert udp(other_udp) == source
            rounds += 1
        return rounds

    pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
    probe = pool.submit(monitor)
    stack.callback(done.set)
    path = 'inbounds/getClientTraffics/limited'
    deadline = time.monotonic() + 40
    while (stats := api(path))['enable']:
        assert time.monotonic() < deadline, 'TUIC quota not applied'
        time.sleep(0.3)
    assert stats['up'] == stats['down'] == 4096
    print('quota', stats['up'], stats['down'])

    # Xray must block the existing relay even before the next TUIC reconcile.
    blocked = [secrets.token_bytes(32), secrets.token_bytes(32)]
    limited_udp.send(blocked[0])
    expect_closed(limited)
    while 'limited' in sessions():
        assert time.monotonic() < deadline, 'depleted QUIC session remained active'
        time.sleep(0.3)
    assert sessions()['control'] == before['control']
    stack.enter_context(datagram(32001)).send(blocked[1])
    fresh = connect(32001)
    fresh.sendall(secrets.token_bytes(32))
    expect_closed(fresh)
    time.sleep(1)
    assert not any(packet in echo.arrivals for packet in blocked), 'packet reached origin after cutoff'

    api(f'inbounds/{inbound}/resetClientTraffic/limited', {})
    row = api(path)
    assert row['enable'] and row['up'] == row['down'] == 0 and row['allTime'] == 8192
    # Allow one full ten-second sidecar reconciliation interval.
    time.sleep(12)
    tcp(connect(32001))
    udp(stack.enter_context(datagram(32001)))
    after = sessions()
    assert after['limited'] != before['limited'] and after['control'] == before['control']
    done.set()
    rounds = probe.result()
    assert rounds > 1
    assert subprocess.check_output(['pidof', 'xray-linux-'+arch]).strip() == pid
    print('PASS active and fresh TUIC blocked, restored, continuous control TCP + UDP + QUIC ID',
          rounds, 'rounds, Xray PID', pid.decode())
