"""Sends one UDP packet to the target through a local SOCKS5 proxy, prints the reply."""
import socket, struct, sys

port = int(sys.argv[1])
ctl = socket.create_connection(("127.0.0.1", port), timeout=8)
ctl.sendall(b"\x05\x01\x00")
ctl.recv(2)
ctl.sendall(b"\x05\x03\x00\x01" + bytes(6))
reply = ctl.recv(10)
relay = struct.unpack("!H", reply[8:10])[0]
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(8)
udp.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("11.200.0.20") + struct.pack("!H", 9000) + b"hi", ("127.0.0.1", relay))
print(udp.recv(512)[10:].decode())
