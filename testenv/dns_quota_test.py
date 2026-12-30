"""Run inside an isolated disposable panel container only. See docs/DNSCORES.md."""
import base64
import json
from pathlib import Path
import secrets
import socketserver
import subprocess
import threading
import time
import uuid

from quota_lab import api, arch, check_control, check_limit, Echo, expect_closed, expect_denied, login, origin, ready, stage, transfer

fixtures = Path('/fixtures')


def start(family, port):
    domain = 'pair.example'
    server = dict(domain=domain, targetPort='31001')
    client = dict(domain=domain, peerPort=str(port))
    if family == 'slipstream':
        version = 'v0.1.1'
        subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
                        '-keyout','key.pem','-out','cert.pem','-nodes','-days','1','-subj','/CN='+domain,
                        '-addext','subjectAltName=DNS:'+domain], check=True)
        client['certificate'] = server['certificate'] = base64.b64encode(Path('cert.pem').read_bytes()).decode()
        server['privateKey'] = base64.b64encode(Path('key.pem').read_bytes()).decode()
    elif family == 'masterdns':
        version = 'v2026.11.18.210322-7198b45'
        server['sharedKey'] = client['sharedKey'] = secrets.token_hex(16)
    else:
        version = '20260501' if family == 'dnstt' else 'v0.2.9'
        subprocess.run([fixtures/f'dnstt-server-20260501-linux-{arch}', '-gen-key', '-privkey-file', family+'.key',
                        '-pubkey-file', family+'.pub'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server['privateKey'] = Path(family+'.key').read_text().strip()
        client['publicKey'] = Path(family+'.pub').read_text().strip()
    for role, options, listen in [('server', server, port), ('client', client, port+100)]:
        kind = family+'-'+role
        if family == 'slipstream':
            folder = 'slipstream-linux-'+('x86_64' if arch == 'amd64' else arch)
            stage(kind, version, fixtures/(folder+'.tar.gz'), folder+'/'+kind)
        elif family == 'masterdns':
            name = 'MasterDnsVPN_'+role.title()+'_Linux_'+arch.upper()
            stage(kind, version, Path('/master')/version/(name+'.tar.gz'), name+'_'+version)
        else:
            suffix = '-20260501' if family == 'dnstt' else ''
            stage(kind, version, fixtures/(kind+suffix+'-linux-'+arch))
        instance = dict(Name=kind, Kind=kind, Version=version, Port=listen, Options=options)
        api('cores', dict(Action='create', Instance=instance))
        api('cores', dict(Action='start', Instance=dict(Name=kind)))
    return port+100


def check_account(port, members):
    path = 'inbounds/accounts'
    ids = [api('inbounds/getClientTraffics/'+m['email'])['id'] for m in members]
    api(path, dict(Action='save', Name='shared', Enabled=True, Protocols='vless', Quota=8192, Members=ids))
    with transfer(port, members[0], 2048) as first, transfer(port, members[1], 2048) as second:
        deadline = time.monotonic()+45
        while True:
            account, = api(path)
            if all(c['Held'] for c in account['Clients']):
                break
            assert time.monotonic() < deadline, 'central quota not applied'
            time.sleep(0.5)
        assert account['Used'] == 8192
        expect_closed(first)
        expect_closed(second)
    for member in members:
        expect_denied(port, member)
    api(path, dict(Action='reset', ID=account['ID']))
    for member in members:
        ready(port, member)
    print('PASS shared quota, both members closed, denied and restored')


login()
families = ['dnstt', 'vaydns', 'masterdns', 'slipstream']
users = [dict(id=str(uuid.uuid4()), email='lab'+name, subId=secrets.token_hex(8),
              totalGB=8192 if name in families+['immediate'] else 0, enable=True)
         for name in families+['shared1', 'shared2', 'immediate', 'control']]
inbound = api('inbounds/add', dict(enable=True, listen='127.0.0.1', port=31001, remark='quota', protocol='vless',
              settings=json.dumps(dict(clients=users, decryption='none')), sniffing='{"enabled":false}',
              streamSettings='{"network":"tcp","security":"none"}'))['id']
with socketserver.ThreadingTCPServer((origin, 31111), Echo) as echo:
    echo.daemon_threads = True
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    def check(family, port, inbound, user, control, immediate=False):
        def run():
            if family == 'central':
                check_account(port, user)
                time.sleep(32)  # Keep probing through the next 30-second restart check.
            else:
                check_limit(family, port, inbound, user, control, immediate)
        check_control(port, control, run, family)

    for index, family in enumerate(families):
        check(family, start(family, 32001+index), inbound, users[index], users[-1])

    check('dnstt', 32101, inbound, users[-2], users[-1], immediate=True)
    check('central', 32101, inbound, users[-4:-2], users[-1])
