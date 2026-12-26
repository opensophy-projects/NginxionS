"""Loopback CI origin. Only records the harmless test requests."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def handle_request(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        payload = json.dumps([self.command, self.path, data.decode()]).encode()
        # Keep each record below the container runtime's log split threshold.
        print(json.dumps([self.command, self.path, len(data)]), flush=True)
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = handle_request


ThreadingHTTPServer((os.getenv("BIND", "127.0.0.1"), 8000), Handler).serve_forever()
