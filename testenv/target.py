"""Answers every HTTP request and UDP packet with the address it came from."""
import http.server, socket, threading, time


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 9000))
    while True:
        _, peer = s.recvfrom(512)
        s.sendto(peer[0].encode(), peer)


class Who(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":  # keeps the panel's outbound test running long enough to dial
            time.sleep(8)
        body = self.client_address[0].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


threading.Thread(target=udp, daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", 80), Who).serve_forever()
