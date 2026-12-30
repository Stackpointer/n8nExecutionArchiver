"""Authenticated, local-only control channel for the single archive worker."""
from __future__ import annotations

import hmac
import json
import re
import threading
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ID = re.compile(r"[A-Za-z0-9_-]{1,100}\Z")
TOKEN = re.compile(r"[A-Za-z0-9._~-]{32,128}\Z")


class ScanRequests:
    """Coalesce requests into the next pass; only the existing worker touches SQLite."""
    def __init__(self, maximum=128):
        self.maximum = maximum
        self.condition = threading.Condition()
        self.requests = OrderedDict()

    def request(self, request_id):
        with self.condition:
            if request_id in self.requests:
                return dict(self.requests[request_id])
            while len(self.requests) >= self.maximum:
                completed = next((k for k, v in self.requests.items()
                                  if v["status"] in ("completed", "partial", "failed")), None)
                if completed is None:
                    return None
                del self.requests[completed]
            record = {"requestId": request_id, "status": "queued"}
            self.requests[request_id] = record
            self.condition.notify()
            return dict(record)

    def status(self, request_id):
        with self.condition:
            record = self.requests.get(request_id)
            return dict(record) if record is not None else None

    def begin(self):
        with self.condition:
            ids = [k for k, v in self.requests.items() if v["status"] == "queued"]
            for k in ids:
                self.requests[k]["status"] = "running"
            return ids

    def finish(self, ids, status, **counts):
        with self.condition:
            for k in ids:
                self.requests[k].update(status=status, **counts)

    def wait(self, seconds):
        with self.condition:
            self.condition.wait_for(
                lambda: any(x["status"] == "queued" for x in self.requests.values()),
                timeout=seconds,
            )


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_control(requests, token, host="127.0.0.1", port=8788):
    if not TOKEN.fullmatch(token):
        raise ValueError("ARCHIVER_TRIGGER_TOKEN must have 32–128 URL-safe characters")

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def log_message(self, *_):
            # Do not log request headers, IDs, secrets, or bodies.
            pass

        def reply(self, code, payload):
            content = json.dumps(payload, separators=(",", ":")).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_POST(self):
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth.encode(), ("Bearer " + token).encode()):
                return self.reply(401, {"error": "unauthorized"})
            if self.path != "/control":
                return self.reply(404, {"error": "not_found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 2048:
                    return self.reply(400, {"error": "invalid_body_length"})
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict) or set(body) != {"action", "requestId"}:
                    raise ValueError()
                request_id = body["requestId"]
                if not isinstance(request_id, str) or not ID.fullmatch(request_id):
                    raise ValueError()
            except (ValueError, UnicodeError, TimeoutError):
                return self.reply(400, {"error": "invalid_request"})
            if body["action"] == "scan":
                result = requests.request(request_id)
                return self.reply(202 if result else 429, result or {"error": "queue_full"})
            if body["action"] == "status":
                result = requests.status(request_id)
                return self.reply(200 if result else 404, result or {"error": "unknown_request"})
            return self.reply(400, {"error": "invalid_action"})

        def do_GET(self):
            self.reply(405, {"error": "method_not_allowed"})

    server = ControlServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, name="archive-control", daemon=True)
    thread.start()
    return server
