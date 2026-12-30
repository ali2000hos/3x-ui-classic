"""Panel-managed Hysteria 2 and MASQUE with two authenticated QUIC clients in a disposable lab."""
import base64
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import socketserver
import subprocess
import threading
import time
import sys
import uuid

from quota_lab import Echo, api, arch, check_control, check_limit, login, origin, switch_build
from quota_udp import check_udp

protocol, mode = sys.argv[1:3]
optional = sys.argv[3:] == ["quota"]
assert protocol in ('hysteria', 'masque') and mode in ('udp', 'tcp')
login()
if optional:
    assert api('server/xrayBuild')['selected'] == 'official'
    assert switch_build('quota')['running']
xray = '/app/bin/xray-linux-'+arch
name = 'quota.test'
cert = json.loads(subprocess.check_output([xray, 'tls', 'cert', '-ca', '-domain='+name, '-json=true']))
pin = hashlib.sha256(base64.b64decode(''.join(cert['certificate'][1:-1]))).hexdigest()
users = [dict(email=email, subId=secrets.token_hex(8), totalGB=quota, enable=True)
         for email, quota in [('limited', 8192), ('control', 0)]]
stream = dict(network=protocol, security='tls', tlsSettings=dict(serverName=name, alpn=['h3'], certificates=[cert]))
if protocol == 'hysteria':
    for u in users:
        u.update(auth=secrets.token_hex(16))
    settings = dict(clients=users, version=2)
    stream.update(hysteriaSettings=dict(version=2))
else:
    for u in users:
        u.update(id=str(uuid.uuid4()), password=secrets.token_urlsafe(24))
    settings = dict(clients=users, address=['10.14.0.1/24'])
    stream.update(masqueSettings=dict(path='/ip'))
inbound = api('inbounds/add', dict(enable=True, listen='127.0.0.1', port=31888, remark='quota',
              protocol=protocol, settings=json.dumps(settings), sniffing='{"enabled":false}',
              streamSettings=json.dumps(stream)))['id']

# Separate client pools exercise both existing sessions and fresh authentication.
routes = dict(limited=users[0], control=users[1], denied=users[0])
# Only the pinned upstream binary predating XTLS/Xray-core#7797 needs a fresh pool.
if not optional and protocol == 'hysteria' and b' cb0b20e (' in subprocess.check_output([xray, 'version']):
    routes['restored'] = users[0]
print('Recovery via', 'fresh client' if 'restored' in routes else 'same client outbound')
local = {tag: dict(id=str(uuid.uuid4()), email=tag) for tag in routes}
outbounds = []
for tag, u in routes.items():
    peer = dict(address='127.0.0.1', port=31888)
    options = dict(stream, tlsSettings=dict(serverName=name, alpn=['h3'], pinnedPeerCertSha256=pin))
    if protocol == 'hysteria':
        peer.update(version=2)
        options.update(hysteriaSettings=dict(version=2, auth=u['auth']))
    else:
        token = base64.b64encode((u['email']+':'+u['password']).encode()).decode()
        options.update(masqueSettings=dict(path='/ip', headers=dict(Authorization='Basic '+token)))
    outbounds.append(dict(protocol=protocol, tag=tag, settings=peer, streamSettings=options))
config = dict(inbounds=[dict(listen='127.0.0.1', port=31100, protocol='vless',
              settings=dict(clients=list(local.values()), decryption='none'))], outbounds=outbounds,
              routing=dict(rules=[dict(type='field', user=[tag], outboundTag=tag) for tag in routes]))


def check_streams():
    check_limit(protocol, 31100, inbound, local['limited'], local['control'],
                fresh=local['denied'], restored=local.get('restored'))


# Keep the client name distinct so pidof only checks the panel-managed server.
official = Path('/tmp/quota-official-client')
shutil.copy(official if official.is_file() else xray, 'quic-client')
with subprocess.Popen(['./quic-client', 'run', '-c', 'stdin:'], stdin=subprocess.PIPE) as client:
    try:
        client.stdin.write(json.dumps(config).encode())
        client.stdin.close()
        if mode == 'udp':
            time.sleep(2)
            check_udp(31100, inbound, local['limited'], local['control'], local['denied'], local.get('restored'))
        else:
            with socketserver.ThreadingTCPServer((origin, 31111), Echo) as echo:
                echo.daemon_threads = True
                threading.Thread(target=echo.serve_forever, daemon=True).start()
                check_control(31100, local['control'], check_streams, protocol)
        # Verify the panel hosted the h3 listener on UDP in this network namespace.
        assert any(line.split()[1].endswith(f':{31888:04X}')
                   for table in Path('/proc/net').glob('udp*')
                   for line in table.read_text().splitlines()[1:]), 'missing QUIC listener'
    finally:
        client.terminate()

if optional:
    assert switch_build('official')['running']
    print('PASS official rollback')
