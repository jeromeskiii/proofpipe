#!/usr/bin/env python3
"""Small intentionally vulnerable web app used to exercise the web proof pipeline.

Endpoints:
  /health                       health check
  /search?q=                    SQL injection (sqlite LIKE query; error, boolean, and time proofs)
  /greet?name=                  reflected XSS
  /fetch?url=                   SSRF
  /api/invoice?id=              IDOR (no ownership check)
  /admin                        auth bypass via trusted X-Forwarded-For
  /ping?host=                   shell command injection
"""

import argparse
import json
import sqlite3
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB_LOCK = threading.Lock()
CONN = sqlite3.connect(":memory:", check_same_thread=False)
# Time-based SQLi proofs use sleep(seconds) in the injected WHERE clause.
CONN.create_function("sleep", 1, lambda seconds: (time.sleep(float(seconds)), 1)[1])
CONN.execute("CREATE TABLE items(name TEXT)")
CONN.executemany("INSERT INTO items(name) VALUES (?)", [("widget",), ("gadget",), ("sprocket",)])
CONN.execute(
    "CREATE TABLE invoices(id INTEGER PRIMARY KEY, owner TEXT, item TEXT, amount INTEGER, note TEXT)"
)
CONN.executemany(
    "INSERT INTO invoices VALUES (?,?,?,?,?)",
    [
        (1, "alice", "Widget", 42, "alice-own"),
        (2, "bob", "Bob's Secret", 1337, "bob-private"),
    ],
)
CONN.commit()


class Handler(BaseHTTPRequestHandler):
    server_version = "VulnDemo/1.0"

    def log_message(self, fmt, *args):  # keep stdout clean for the harness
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

        try:
            if path == "/health":
                return self._send(200, "ok")

            if path == "/search":
                q = one("q")
                sql = f"SELECT name FROM items WHERE name LIKE '%{q}%'"
                try:
                    with DB_LOCK:
                        rows = CONN.execute(sql).fetchall()
                except sqlite3.Error as exc:
                    return self._send(500, f"SQL error: {exc}")
                body = "\n".join(row[0] for row in rows) or "no results"
                return self._send(200, body)

            if path == "/greet":
                name = one("name")
                html = f"<html><body><h1>Hello, {name}</h1></body></html>"
                return self._send(200, html, "text/html; charset=utf-8")

            if path == "/fetch":
                target = one("url")
                if not target:
                    return self._send(400, "missing url")
                try:
                    with urllib.request.urlopen(target, timeout=3) as resp:
                        body = resp.read(4096).decode("utf-8", "replace")
                except Exception as exc:
                    return self._send(502, f"fetch failed: {exc}")
                return self._send(200, body)

            if path == "/api/invoice":
                try:
                    inv_id = int(one("id"))
                except ValueError:
                    return self._send(400, "bad id")
                with DB_LOCK:
                    row = CONN.execute(
                        "SELECT id, owner, item, amount, note FROM invoices WHERE id = ?",
                        (inv_id,),
                    ).fetchone()
                if not row:
                    return self._send(404, "not found")
                payload = {
                    "id": row[0],
                    "owner": row[1],
                    "item": row[2],
                    "amount": row[3],
                    "note": row[4],
                }
                return self._send(200, json.dumps(payload), "application/json")

            if path == "/ticket/form":
                html = '<form method="GET" action="/ticket"><input name="csrf" value="csrf-demo-123"></form>'
                return self._send(
                    200,
                    html,
                    "text/html; charset=utf-8",
                    {"Set-Cookie": "ticket_session=ok; Path=/"},
                )

            if path == "/ticket":
                cookie = self.headers.get("Cookie", "")
                if "ticket_session=ok" not in cookie:
                    return self._send(403, "missing ticket session")
                if one("csrf") != "csrf-demo-123":
                    return self._send(403, "bad csrf")
                try:
                    ticket_id = int(one("id"))
                except ValueError:
                    return self._send(400, "bad id")
                with DB_LOCK:
                    row = CONN.execute(
                        "SELECT id, owner, item, amount, note FROM invoices WHERE id = ?",
                        (ticket_id,),
                    ).fetchone()
                if not row:
                    return self._send(404, "not found")
                payload = {
                    "id": row[0],
                    "owner": row[1],
                    "item": row[2],
                    "amount": row[3],
                    "note": row[4],
                }
                return self._send(200, json.dumps(payload), "application/json")

            if path == "/admin":
                xff = self.headers.get("X-Forwarded-For", "")
                if xff.strip() == "127.0.0.1":
                    return self._send(200, "Admin Console - internal flag{proofpipe_demo}")
                return self._send(403, "Forbidden")

            if path == "/ping":
                host = one("host")
                proc = subprocess.run(
                    ["sh", "-c", f"echo pinging {host}"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                out = (proc.stdout + proc.stderr) or "no output"
                return self._send(200, out)

            return self._send(404, "not found")
        except Exception as exc:  # noqa: BLE001
            return self._send(500, f"error: {exc}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"LISTENING {srv.server_address[1]}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
