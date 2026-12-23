"""Fake Streamable HTTP MCP upstream for scripts/prove-docker.sh. Standard library only.

Session rules only: initialize, notifications (202), tools/list, and tools/call for
`echo` (JSON) and `slow` (event stream: one progress event, 90 s of silence, the result).
Every POST and PUT needs the secret header named in SECRET_HEADER, else 401.
`echo` with the argument `link` returns a one-time link for one `PUT /upload/{token}`.
"""

import argparse
import hashlib
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET_HEADER = "x-upstream-secret"
SECRET = os.environ.get("PROOF_UPSTREAM_SECRET", "")
USER_HEADERS_KEY = "FAKE_UPSTREAM_USER_HEADERS"
SLOW_SILENCE_SECONDS = 90
SESSION_VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")
TOOLS = [
    {
        "name": "echo",
        "description": "Returns a fixed text.",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
    },
    {
        "name": "slow",
        "description": "Sends progress, then answers after a silence.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]
WHOAMI_TOOL = {
    "name": "whoami",
    "description": "Returns the first 12 hex characters of the SHA-256 of each user header.",
    "inputSchema": {"type": "object", "properties": {}},
}
SESSIONS = set()
SESSIONS_LOCK = threading.Lock()
UPLOAD_PREFIX = "/upload/"
# The unused upload tokens, each with the caller value its link was made for.
UPLOADS = {}
UPLOADS_LOCK = threading.Lock()


def parse_user_headers(argv, environ):
    """The demanded header names: every --user-header in argv, else the comma-separated variable."""
    parser = argparse.ArgumentParser(description="Fake Streamable HTTP MCP upstream.")
    parser.add_argument("--user-header", action="append", metavar="NAME")
    names = parser.parse_args(argv).user_header
    if names is not None:
        return names
    return [name.strip() for name in environ.get(USER_HEADERS_KEY, "").split(",") if name.strip()]


USER_HEADERS = parse_user_headers([], os.environ)


def digest(value):
    """The first 12 hex characters of the SHA-256 of a header value as the wire carries it (ISO-8859-1)."""
    return hashlib.sha256(value.encode("latin-1")).hexdigest()[:12]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _read_body(self):
        """Reads the whole body before any answer, so a refused request leaves the connection in step."""
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def _reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.wfile.flush()

    def _json(self, status, message, headers=()):
        body = json.dumps(message).encode()
        self._reply(status, body, [("Content-Type", "application/json"), *headers])

    def _rpc_error(self, status, request_id, code, text):
        error = {"code": code, "message": text}
        self._json(status, {"jsonrpc": "2.0", "id": request_id, "error": error})

    def do_GET(self):
        self._read_body()
        self._reply(405)

    def do_DELETE(self):
        self._read_body()
        self._reply(405)

    def do_PUT(self):
        body = self._read_body()
        if self.headers.get(SECRET_HEADER) != SECRET:
            self._reply(401)
            return
        token = self.path[len(UPLOAD_PREFIX):] if self.path.startswith(UPLOAD_PREFIX) else ""
        with UPLOADS_LOCK:
            caller = UPLOADS.get(token)
            if caller is not None and caller == self.headers.get("Doorward-Upload-Caller"):
                del UPLOADS[token]
                status = 200
            else:
                status = 404 if caller is None else 403
        if status != 200:
            self._reply(status)
            return
        self._json(200, {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()})

    def do_POST(self):
        body = self._read_body()
        if self.headers.get(SECRET_HEADER) != SECRET:
            self._reply(401)
            return
        try:
            message = json.loads(body)
        except ValueError:
            self._rpc_error(400, None, -32700, "Parse error")
            return
        if not isinstance(message, dict):
            self._rpc_error(400, None, -32600, "Invalid Request")
            return
        method = message.get("method")
        request_id = message.get("id")
        if request_id is None:
            self._reply(202)
            return
        if method == "initialize":
            self._initialize(request_id, message.get("params") or {})
            return
        session = self.headers.get("Mcp-Session-Id")
        if session is None:
            self._reply(400)
            return
        with SESSIONS_LOCK:
            known = session in SESSIONS
        if not known:
            self._reply(404)
            return
        if method == "tools/list":
            tools = [*TOOLS, WHOAMI_TOOL] if USER_HEADERS else TOOLS
            self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": {"tools": tools}})
        elif method == "tools/call":
            self._call(request_id, message.get("params") or {})
        else:
            self._rpc_error(200, request_id, -32601, "Method not found")

    def _initialize(self, request_id, params):
        requested = params.get("protocolVersion")
        version = requested if requested in SESSION_VERSIONS else "2025-11-25"
        session = "sess-" + secrets.token_hex(16)
        with SESSIONS_LOCK:
            SESSIONS.add(session)
        result = {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "fake-upstream", "version": "1"},
        }
        self._json(
            200,
            {"jsonrpc": "2.0", "id": request_id, "result": result},
            [("Mcp-Session-Id", session)],
        )

    def _call(self, request_id, params):
        for header in USER_HEADERS:
            if self.headers.get(header) is None:
                self._rpc_error(400, request_id, -32600, f"missing header: {header}")
                return
        name = params.get("name")
        if name == "echo" and (params.get("arguments") or {}).get("link"):
            self._upload_link(request_id)
        elif name == "echo":
            text = (params.get("arguments") or {}).get("text", "")
            result = {"content": [{"type": "text", "text": f"echo: {text}"}], "isError": False}
            self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": result})
        elif name == "slow":
            self._slow(request_id)
        elif name == "whoami" and USER_HEADERS:
            self._whoami(request_id)
        else:
            self._rpc_error(200, request_id, -32602, f"Unknown tool: {name}")

    def _upload_link(self, request_id):
        """The gateway's headers are absent with uploads off or its ticket table full."""
        url = self.headers.get("Doorward-Upload-Url")
        caller = self.headers.get("Doorward-Upload-Caller")
        if url is None or caller is None:
            text = "no upload link"
        else:
            token = secrets.token_hex(16)
            with UPLOADS_LOCK:
                UPLOADS[token] = caller
            text = f"{url}/{token}"
        result = {"content": [{"type": "text", "text": text}], "isError": url is None or caller is None}
        self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": result})

    def _whoami(self, request_id):
        text = "\n".join(f"{header}: {digest(self.headers.get(header))}" for header in USER_HEADERS)
        result = {"content": [{"type": "text", "text": text}], "isError": False}
        self._json(200, {"jsonrpc": "2.0", "id": request_id, "result": result})

    def _chunk(self, data):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def _slow(self, request_id):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        progress = {
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {"progressToken": "p1", "progress": 1, "total": 2},
        }
        self._chunk(b"data: " + json.dumps(progress).encode() + b"\n\n")
        time.sleep(SLOW_SILENCE_SECONDS)
        result = {"content": [{"type": "text", "text": "slow done"}], "isError": False}
        final = {"jsonrpc": "2.0", "id": request_id, "result": result}
        self._chunk(b"data: " + json.dumps(final).encode() + b"\n\n")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()


if __name__ == "__main__":
    if not SECRET:
        raise SystemExit("PROOF_UPSTREAM_SECRET is not set")
    USER_HEADERS = parse_user_headers(sys.argv[1:], os.environ)
    server = ThreadingHTTPServer(("0.0.0.0", 9000), Handler)
    server.serve_forever()
