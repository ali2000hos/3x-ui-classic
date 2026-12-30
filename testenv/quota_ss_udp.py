"""Direct Xray revocation test. Run in an isolated panel image with --network none."""
import base64
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import secrets
import socket
import subprocess
import time

XRAY = next(Path('/app/bin').glob('xray-linux-*'))
HOST = '127.0.0.1'
API = '--server=127.0.0.1:31001'


@contextmanager
def process(config):
    with subprocess.Popen([XRAY, 'run', '-c', 'stdin:'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as p:
        try:
            p.stdin.write(json.dumps(config).encode())
            p.stdin.close()
            port = config['inbounds'][0]['port']
            deadline = time.monotonic() + 8
            while f'0100007F:{port:04X} ' not in Path('/proc/net/udp').read_text():
                assert p.poll() is None and time.monotonic() < deadline, f'UDP listener {port} unavailable'
                time.sleep(0.05)
            yield p
        finally:
            p.terminate()


def check(method):
    modern = method.startswith('2022-')

    def key():
        return base64.b64encode(secrets.token_bytes(16 if '128' in method else 32)).decode()

    users = [dict(email=name, password=key()) for name in ['depleted', 'control']]
    settings = dict(clients=users, network='udp', method=method)
    if modern:
        settings['password'] = key()
    else:
        for u in users:
            u['method'] = method
    inbound = dict(tag='shared', listen=HOST, port=31002, protocol='shadowsocks', settings=settings)
    api = dict(tag='api', listen='127.0.0.1:31001', services=['HandlerService'])
    with ExitStack() as stack:
        origin = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        origin.bind((HOST, 0))
        allow = dict(action='allow', network='udp', ip=[HOST], port=origin.getsockname()[1])
        direct = dict(protocol='freedom', settings=dict(firewall=[allow, dict(action='block')]))
        server = stack.enter_context(process(dict(api=api, inbounds=[inbound], outbounds=[direct])))

        def client(index, port):
            password = users[index]['password']
            if modern:
                password = settings['password']+':'+password
            target = dict(network='udp', address=HOST, port=origin.getsockname()[1])
            local = dict(listen=HOST, port=port, protocol='tunnel', settings=target)
            peer = dict(address=HOST, port=31002, method=method, password=password)
            remote = dict(protocol='shadowsocks', settings=peer)
            stack.enter_context(process(dict(inbounds=[local], outbounds=[remote])))
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.connect((HOST, port))
            sock.settimeout(3)
            return sock

        def exchange(client, denied=False):
            data = secrets.token_bytes(256)
            client.send(data)
            origin.settimeout(0.8 if denied else 3)
            try:
                payload, source = origin.recvfrom(1024)
            except TimeoutError:
                if denied:
                    return
                raise
            assert not denied, 'depleted account reached the UDP origin'
            assert payload == data
            origin.sendto(payload, source)
            assert client.recv(1024) == data
            return source

        target = client(0, 31003)
        other = client(1, 31004)
        fresh = client(0, 31005)
        target_addr = exchange(target)
        control_addr = exchange(other)
        assert target_addr != control_addr
        assert exchange(target) == target_addr
        assert exchange(other) == control_addr
        # Prove the existing downstream path worked before revocation.
        push = secrets.token_bytes(128)
        origin.sendto(push, target_addr)
        assert target.recv(1024) == push
        print(method, 'active target and control', target_addr, control_addr)
        subprocess.run([XRAY, 'api', 'rmu', API, '-tag=shared', 'depleted'], check=True)
        for sock in [target, fresh, target]:
            exchange(sock, denied=True)
            assert exchange(other) == control_addr
        origin.sendto(secrets.token_bytes(128), target_addr)
        target.settimeout(0.8)
        try:
            target.recv(1024)
        except TimeoutError:
            pass
        else:
            raise AssertionError('depleted account received UDP data')
        restored = dict(inbound, settings=dict(settings, clients=users[:1]))
        subprocess.run([XRAY, 'api', 'adu', API, 'stdin:'], input=json.dumps(dict(inbounds=[restored])).encode(), check=True)
        exchange(client(0, 31006))
        assert exchange(other) == control_addr
        assert server.poll() is None
        print('PASS', method, 'same UDP control peer, existing and new target denied, restored, PID', server.pid)


if __name__ == '__main__':
    if not __debug__ or len(Path('/proc/net/route').read_text().splitlines()) > 1:
        raise SystemExit('Use --network none in a disposable container')
    for cipher in ['aes-128-gcm', 'aes-256-gcm', '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm']:
        check(cipher)
