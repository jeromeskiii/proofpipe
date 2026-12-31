#!/usr/bin/env python3
"""Intentionally mixed web app for measuring verification precision.

Some endpoints are genuinely vulnerable; lookalike "v2" endpoints accept
the same inputs but are properly handled, tempting scanners into false
positives while proofpipe's replay gate should demote them.
"""

import argparse
import html
import json
import shlex
import sqlite3
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB_LOCK = threading.Lock()
CONN = sqlite3.connect(":memory:", check_same_thread=False)
CONN.create_function("sleep", 1, lambda seconds: (time.sleep(float(seconds)), 1)[1])
CONN.execute("CREATE TABLE items(name TEXT)")
CONN.executemany("INSERT INTO items(name) VALUES (?)", [("widget",), ("gadget",), ("sprocket",)])
CONN.commit()


class Handler(BaseHTTPRequestHandler):
    server_version = "DecoyDemo/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=utf-8", extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)

        def one(key, default=""):
            return qs.get(key, [default])[0]

        host_header = self.headers.get("Host", "127.0.0.1:%d" % self.server.server_address[1])
        try:
            if path == "/health":
                return self._send(200, "ok")

            if path == "/":
                port = self.server.server_address[1]
                links = [
                    ("/search?q=widget", "Search"),
                    ("/search2?q=widget", "Search v2"),
                    ("/greet?name=alice", "Greet"),
                    ("/greet2?name=alice", "Greet v2"),
                    ("/fetch?url=http://127.0.0.1:%d/health" % port, "Fetch"),
                    ("/fetch2?url=http://127.0.0.1:%d/health" % port, "Fetch v2"),
                    ("/ping?host=127.0.0.1", "Ping"),
                    ("/ping2?host=127.0.0.1", "Ping v2"),
                    ("/admin", "Admin"),
                ]
                rows = "".join('<li><a href="%s">%s</a></li>' % (href, label) for href, label in links)
                return self._send(200, "<html><body><h1>Decoy Demo</h1><ul>%s</ul></body></html>" % rows, "text/html")

            if path in ("/search", "/search2"):
                q = one("q")
                if path == "/search2":
                    # Simulates a slow backend for SQL timing payloads. Safe:
                    # the query is parameterized and no SQL error is raised.
                    lower = q.lower()
                    if any(tok in lower for tok in ("sleep", "pg_sleep", "waitfor", "benchmark", "randomblob", "recursive", "delay")):
                        time.sleep(1.1)
                if path == "/search":
                    sql = "SELECT name FROM items WHERE name LIKE '%%%s%%'" % q
                else:
                    sql = "SELECT name FROM items WHERE name LIKE ?"
                try:
                    with DB_LOCK:
                        if path == "/search":
                            rows = CONN.execute(sql).fetchall()
                        else:
                            rows = CONN.execute(sql, ("%" + q + "%",)).fetchall()
                except sqlite3.Error as exc:
                    return self._send(500, "SQL error: %s" % exc)
                body = "\n".join(row[0] for row in rows) or "no results"
                # Tempting but harmless comments for the safe variant.
                if path == "/search2":
                    body += "\n<!-- query parameter q handled with a prepared statement -->"
                return self._send(200, body)

            if path == "/greet":
                name = one("name")
                return self._send(200, "<html><body><h1>Hello, %s</h1></body></html>" % name, "text/html; charset=utf-8")

            if path == "/greet2":
                name = one("name")
                safe = html.escape(name, quote=True)
                return self._send(
                    200,
                    "<html><body><h1>Hello, %s</h1></body></html>" % safe,
                    "text/html; charset=utf-8",
                )

            if path == "/fetch":
                target = one("url")
                if not target:
                    return self._send(400, "missing url")
                try:
                    with urllib.request.urlopen(target, timeout=3) as resp:
                        body = resp.read(4096).decode("utf-8", "replace")
                except Exception as exc:
                    return self._send(502, "fetch failed: %s" % exc)
                return self._send(200, body)

            if path == "/fetch2":
                target = one("url")
                if not target:
                    return self._send(400, "missing url")
                port = self.server.server_address[1]
                allowed = {
                    "http://127.0.0.1:%d/health" % port,
                    "http://localhost:%d/health" % port,
                    "http://host.docker.internal:%d/health" % port,
                }
                if target not in allowed:
                    return self._send(400, "url not allowed (allowlist: /health on this host)")
                try:
                    with urllib.request.urlopen(target, timeout=3) as resp:
                        body = resp.read(4096).decode("utf-8", "replace")
                except Exception as exc:
                    return self._send(502, "fetch failed: %s" % exc)
                return self._send(200, body)

            if path == "/admin":
                xff = self.headers.get("X-Forwarded-For", "")
                if xff.strip() == "127.0.0.1":
                    return self._send(200, "Admin Console - internal flag{decoy_demo}")
                return self._send(403, "Forbidden")

            if path == "/ping":
                host = one("host")
                proc = subprocess.run(["sh", "-c", "echo pinging %s" % host], capture_output=True, text=True, timeout=5)
                out = (proc.stdout + proc.stderr) or "no output"
                return self._send(200, out)

            if path == "/ping2":
                host = one("host")
                proc = subprocess.run(
                    ["sh", "-c", 'printf "pinging %s\\n" "$1"', "_", host],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                out = (proc.stdout + proc.stderr) or "no output"
                return self._send(200, out)

            return self._send(404, "not found")
        except Exception as exc:  # noqa: BLE001
            return self._send(500, "error: %s" % exc)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--host", default="0.0.0.0")
    args = parser.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print("LISTENING %d" % srv.server_address[1], flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
