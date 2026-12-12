"""A loopback HTTP server for the probe tests: scripted ``(status, body)`` answers per path."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Stub:
    """Answer each path from its list; the last entry repeats once the list would run out."""

    def __init__(self, routes: dict[str, list[tuple[int, bytes]]]) -> None:
        self.routes, self.seen = {path: list(v) for path, v in routes.items()}, []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # the BaseHTTPRequestHandler name
                stub.seen.append(self.path)
                answers = stub.routes.get(self.path) or [(404, b"")]
                status, body = answers.pop(0) if len(answers) > 1 else answers[0]
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # keep the test output clean
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()
