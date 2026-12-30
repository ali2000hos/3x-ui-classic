"""Live VLESS datagrams with an isolated UDP echo destination. See DNSCORES.md."""
import json
import secrets
import socket
import socketserver
import threading
import time
import uuid

from quota_lab import api, core_pid, login, origin


class DatagramEcho(socketserver.BaseRequestHandler):
    def handle(self):
        packet, listener = self.request
        self.server.arrivals[packet] = self.client_address
        listener.sendto(packet, self.client_address)


def association(port, user):
    conn = socket.create_connection(('127.0.0.1', port), timeout=4)
    conn.sendall(b'\0'+uuid.UUID(user['id']).bytes+b'\0\2'+(31111).to_bytes(2,'big')+b'\x01'+socket.inet_aton(origin))
    return conn


def packet(conn, first=False, allowed=True):
    data = secrets.token_bytes(1024)
    frame = len(data).to_bytes(2, 'big')+data
    try:
        conn.sendall(frame)
        expected = (b'\0\0' if first else b'')+frame
        with conn.makefile('rb') as stream:
            reply = stream.read(len(expected))
    except (ConnectionError, TimeoutError):
        if allowed:
            raise
        reply = b''
    if allowed:
        if not reply or reply == b'\0\0':
            raise ConnectionError('no datagram')
        assert reply == expected, ('UDP echo failed', len(reply))
    else:
        assert not reply
    return data


def check_udp(port, inbound, limited, control, fresh=None, reset=None):
    path = 'inbounds/getClientTraffics/'+limited['email']
    pid = core_pid()
    assert pid.isdigit()
    with socketserver.UDPServer((origin, 31111), DatagramEcho) as echo:
        echo.arrivals = {}
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        with association(port, control) as other, association(port, limited) as target:
            source = echo.arrivals[packet(other, first=True)]
            for i in range(4):
                packet(target, first=i == 0)
            deadline = time.monotonic()+40
            while (stats := api(path))['enable']:
                assert time.monotonic() < deadline, (stats['up'], stats['down'])
                assert echo.arrivals[packet(other)] == source
                time.sleep(0.3)
            print('quota reached', stats['up'], stats['down'])
            assert stats['up'] == stats['down'] == 4096
            blocked = [packet(target, allowed=False)]
            # Try another flow on the existing client and a separate QUIC client pool.
            for user in ([fresh, limited] if fresh else [limited]):
                with association(port, user) as new:
                    blocked.append(packet(new, first=True, allowed=False))
            for _ in range(4):
                time.sleep(0.2)
                assert echo.arrivals[packet(other)] == source
            assert not any(data in echo.arrivals for data in blocked), 'packet reached origin after cutoff'
            api(f'inbounds/{inbound}/resetClientTraffic/'+limited['email'], {})
            stats = api(path)
            assert stats['enable'] and stats['up'] == stats['down'] == 0
            assert stats['total'] == stats['allTime'] == 8192
            try:
                with association(port, reset or limited) as restored:
                    packet(restored, first=True)
            except (ConnectionError, TimeoutError):
                if not fresh:
                    raise
                # Xray MASQUE caches failed authentication on this outbound for one second.
                time.sleep(1.1)
                with association(port, reset or limited) as restored:
                    packet(restored, first=True)
            assert echo.arrivals[packet(other)] == source
            assert core_pid() == pid
            print('PASS active and fresh UDP blocked, restored, control source unchanged, Xray PID', pid.decode())


if __name__ == '__main__':
    login()
    users = [dict(id=str(uuid.uuid4()), email=name, subId=secrets.token_hex(8), enable=True,
                  totalGB=quota) for name, quota in [('limited',8192), ('control',0)]]
    inbound = api('inbounds/add', dict(enable=True, listen='127.0.0.1', port=31001, remark='quota', protocol='vless',
                  settings=json.dumps(dict(clients=users, decryption='none')), sniffing='{"enabled":false}',
                  streamSettings='{"network":"tcp","security":"none"}'))['id']
    check_udp(31001, inbound, *users)
