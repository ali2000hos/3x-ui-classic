"""Panel-managed Shadowsocks quota enforcement with a live Xray client."""
import base64
import json
import secrets
import shutil
import socketserver
import subprocess
import threading
import uuid

from quota_lab import Echo, api, arch, check_control, check_limit, expect_denied, login, origin
from quota_udp import check_udp


login()
pid = subprocess.check_output(['pidof', 'xray-linux-'+arch]).strip()
assert pid.isdigit()
cases, local, outbounds = [], [], []
for index, method in enumerate(['aes-128-gcm', 'aes-256-gcm', '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm']):
    def key():
        return base64.b64encode(secrets.token_bytes(16 if '128' in method else 32)).decode()

    port = 31880 + index
    modern = method.startswith('2022-')
    users = [dict(email=role+str(index), password=key(), method='' if modern else method,
                  enable=True, subId=secrets.token_hex(8), totalGB=0 if role == 'control' else 8192)
             for role in ['udp', 'tcp', 'control']]
    settings = dict(clients=users, method=method, network='tcp,udp', password=key(), ivCheck=False)
    inbound = api('inbounds/add', dict(enable=True, listen='127.0.0.1', port=port, remark=method,
                  protocol='shadowsocks', settings=json.dumps(settings), sniffing='{"enabled":false}',
                  streamSettings='{"network":"tcp","security":"none"}'))['id']
    for user in users:
        password = user['password']
        if modern:
            password = settings['password']+':'+password
        peer = dict(address='127.0.0.1', port=port, method=method, password=password)
        outbounds.append(dict(protocol='shadowsocks', settings=peer, tag=user['email']))
        local.append(dict(id=str(uuid.uuid4()), email=user['email']))
    cases.append((method, inbound, *local[-3:]))

# VLESS only frames local test traffic. Every connection to the panel uses Shadowsocks.
config = dict(log=dict(loglevel='error'), inbounds=[dict(listen='127.0.0.1', port=31100, protocol='vless',
              settings=dict(clients=local, decryption='none'))], outbounds=outbounds,
              routing=dict(rules=[dict(type='field', user=[u['email']], outboundTag=u['email']) for u in local]))


class CountingEcho(Echo):
    def handle(self):
        self.server.connections += 1
        super().handle()


def check_denied(port, user):
    # Shadowsocks can silently drop bad credentials. Verify no TCP connection reached the origin.
    before = echo.connections
    try:
        expect_denied(port, user)
    except TimeoutError:
        pass
    assert echo.connections == before, 'depleted TCP reached origin'


def test_case():
    check_udp(31100, inbound, udp, control)
    check_limit(method, 31100, inbound, tcp, control, deny=check_denied)


shutil.copy('/app/bin/xray-linux-'+arch, 'ss-client')
with socketserver.ThreadingTCPServer((origin, 31111), CountingEcho) as echo:
    echo.connections = 0
    echo.daemon_threads = True
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    with subprocess.Popen(['./ss-client', 'run', '-c', 'stdin:'], stdin=subprocess.PIPE) as client:
        try:
            client.stdin.write(json.dumps(config).encode())
            client.stdin.close()
            for method, inbound, udp, tcp, control in cases:
                print('Testing', method)
                check_control(31100, control, test_case, method)
                assert subprocess.check_output(['pidof', 'xray-linux-'+arch]).strip() == pid, 'Xray restarted since inbound creation'
        finally:
            client.terminate()
