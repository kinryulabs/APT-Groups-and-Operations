#!/usr/bin/env python3
"""The APT sheet's dashboard: a read-only web page over the pipeline's files.

Listens on loopback only; the Oneview hub is the way in from the LAN (it adds the login). GET and HEAD only.
    APT_APP        the deployed application folder (default /srv/apt-sheet/app)
    APT_DASH_PORT  default 8986
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import data  # noqa: E402

APP = Path(os.environ.get("APT_APP", "/srv/apt-sheet/app"))
PORT = int(os.environ.get("APT_DASH_PORT", "8986"))
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/world.json": ("world.json", "application/json")}
_lock, _cache = threading.Lock(), {"key": None, "body": b""}


def api():
    """The payload as JSON, rebuilt only when one of the files it reads has changed."""
    key = tuple(sorted((str(p), p.stat().st_mtime_ns) for p in data.inputs(APP) if p.exists()))
    with _lock:
        if key != _cache["key"]:
            _cache.update(key=key, body=json.dumps(data.payload(APP), ensure_ascii=False, separators=(",", ":")).encode())
        return _cache["body"]


class Handler(BaseHTTPRequestHandler):
    server_version = "apt-sheet-dash"

    def reply(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        try:
            if path in STATIC:
                name, ctype = STATIC[path]
                return self.reply(200, (HERE / name).read_bytes(), ctype)
            if path == "/api/data":
                return self.reply(200, api(), "application/json")
            if path == "/healthz":
                return self.reply(200, b"ok\n", "text/plain")
            return self.reply(404, b"not found\n", "text/plain")
        except Exception as e:                         # a broken input file must not take the page down
            return self.reply(500, f"{type(e).__name__}: {e}\n".encode(), "text/plain")

    do_HEAD = do_GET

    def log_message(self, fmt, *args):                 # the hub polls every minute; keep the journal for errors
        if not (len(args) > 1 and str(args[1]).startswith("2")):
            sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
