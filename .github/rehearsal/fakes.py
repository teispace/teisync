"""Stand-ins for the services the production rehearsal can't reach: FCM's OAuth token endpoint and its HTTP v1 send
endpoint. Runs in a container on the compose network as `teisync-fakes`; GET /seen lists the messages sent."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock

SEEN = []
LOCK = Lock()


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        if self.path == "/token":
            self.reply(200, {"access_token": "rehearsal", "expires_in": 3600, "token_type": "Bearer"})
        elif self.path.endswith("/messages:send"):
            with LOCK:
                SEEN.append(json.loads(body))
            self.reply(200, {"name": "projects/rehearsal/messages/%d" % len(SEEN)})
        else:
            self.reply(404, {"error": self.path})

    def do_GET(self):
        if self.path == "/seen":
            with LOCK:
                self.reply(200, SEEN)
        else:
            self.reply(404, {"error": self.path})


ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
