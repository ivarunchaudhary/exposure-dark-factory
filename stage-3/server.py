"""HTTP and SQLite boundary for Exposure Stage 2.

Imports `service`. Owns the connection, the per-request transaction, the reply,
and the local operations dashboard.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import service

sys.set_int_max_str_digits(0)

DB_PATH = os.environ.get("EXPOSURE_DB", "/data/exposure.sqlite")
ROOT = os.path.dirname(os.path.abspath(__file__))
ASSETS = {
    "/dashboard": ("dashboard/index.html", "text/html; charset=utf-8"),
    "/dashboard/": ("dashboard/index.html", "text/html; charset=utf-8"),
    "/dashboard/app.js": ("dashboard/app.js", "text/javascript; charset=utf-8"),
    "/dashboard/app.css": ("dashboard/app.css", "text/css; charset=utf-8"),
}


class FramingError(Exception):
    pass


class IncompleteRead(Exception):
    pass


class CIHeaders:
    def __init__(self, headers):
        self._headers = headers

    def get(self, key, default=None):
        value = self._headers.get(key)
        return default if value is None else value

    def __getitem__(self, key):
        value = self._headers.get(key)
        if value is None:
            raise KeyError(key)
        return value

    def __contains__(self, key):
        return self._headers.get(key) is not None

    def __iter__(self):
        return iter(self._headers.keys())


def open_db(path: str) -> sqlite3.Connection:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path, isolation_level=None, timeout=10)
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def init_db(path: str = DB_PATH) -> None:
    conn = open_db(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        service.init_db(conn)
        if conn.in_transaction:
            conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def static_asset(method: str, target: str):
    if method != "GET":
        return None
    spec = ASSETS.get(urlsplit(target).path)
    if spec is None:
        return None
    rel, content_type = spec
    with open(os.path.join(ROOT, rel), "rb") as handle:
        return content_type, handle.read()


def dispatch(conn: sqlite3.Connection, method: str, target: str, headers, raw_body: bytes):
    conn.execute("BEGIN IMMEDIATE")
    try:
        status, payload = service.handle(conn, method, target, headers, raw_body)
        body = b"" if payload is None else json.dumps(
            payload, allow_nan=False, ensure_ascii=False
        ).encode("utf-8")
        if not isinstance(status, int):
            raise TypeError("status")
        conn.execute("COMMIT")
        return status, body, payload is not None
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_GET(self):
        self._serve()

    def do_POST(self):
        self._serve()

    def do_PUT(self):
        self._serve()

    def do_PATCH(self):
        self._serve()

    def do_DELETE(self):
        self._serve()

    def do_HEAD(self):
        self._serve()

    def do_OPTIONS(self):
        self._serve()

    def _read_exact(self, length: int) -> bytes:
        body = self.rfile.read(length)
        if len(body) != length:
            raise IncompleteRead()
        return body

    def _read_chunked(self) -> bytes:
        chunks = []
        while True:
            line = self.rfile.readline(65536)
            if not line:
                raise IncompleteRead()
            try:
                size = int(line.split(b";", 1)[0], 16)
            except ValueError as exc:
                raise FramingError() from exc
            if size == 0:
                while True:
                    trailer = self.rfile.readline(65536)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                return b"".join(chunks)
            chunks.append(self._read_exact(size))
            if self.rfile.readline(2) not in (b"\r\n", b"\n"):
                raise FramingError()

    def _read_body(self) -> bytes:
        encoding = self.headers.get("Transfer-Encoding")
        if encoding and "chunked" in encoding.lower():
            return self._read_chunked()
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise FramingError() from exc
        if length < 0:
            raise FramingError()
        return self._read_exact(length)

    def _serve(self) -> None:
        close = False
        try:
            raw = self._read_body()
        except IncompleteRead:
            return
        except (TimeoutError, OSError):
            return
        except FramingError:
            raw = b""
            close = True
        asset = static_asset(self.command, self.path)
        if asset is not None:
            content_type, body = asset
            try:
                self._send(200, body, False, close, content_type)
            except OSError:
                return
            return
        conn = None
        try:
            conn = open_db(DB_PATH)
            status, body, is_json = dispatch(
                conn, self.command, self.path, CIHeaders(self.headers), raw
            )
        except Exception:
            sys.stderr.write("request failed\n")
            self._send(500, b'{"error":{"code":"internal","message":"internal"}}', True)
            return
        finally:
            if conn is not None:
                conn.close()
        try:
            self._send(status, body, is_json, close)
        except OSError:
            return

    def _send(self, status: int, body: bytes, is_json: bool, close: bool = False, content_type: str | None = None) -> None:
        self.send_response(status)
        if close:
            self.close_connection = True
            self.send_header("Connection", "close")
        if content_type:
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
        elif is_json and body:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    init_db(DB_PATH)
    print(f"listening on 0.0.0.0:{port}", flush=True)
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
