from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sqlite3
import sys
from urllib.parse import parse_qs, urlparse


def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, role TEXT, secret_note TEXT)"
    )
    conn.executemany(
        "INSERT INTO users (username, role, secret_note) VALUES (?, ?, ?)",
        [
            ("alice", "user", "Alice standard profile"),
            ("bob", "user", "Bob standard profile"),
            ("admin", "admin", "ADMIN_PRIVILEGED_SECRET_42"),
        ],
    )
    conn.commit()
    return conn


def lookup_user(conn: sqlite3.Connection, username: str) -> list[dict]:
    # VULNERABLE: unsanitized string interpolation permits SQL injection (CWE-89)
    query = f"SELECT username, role, secret_note FROM users WHERE username = '{username}'"
    rows = conn.execute(query).fetchall()
    return [
        {"username": row[0], "role": row[1], "secret_note": row[2]}
        for row in rows
    ]


def make_handler(conn: sqlite3.Connection):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path != "/user":
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'{"error": "Not Found"}')
                return

            params = parse_qs(parsed.query)
            name = params.get("name", [""])[0]
            try:
                records = lookup_user(conn, name)
                if not records:
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error": "User not found"}')
                    return

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"users": records}).encode("utf-8"))
            except Exception as exc:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(f"ERROR: {exc}".encode("utf-8"))

        def log_message(self, format, *args):
            return

    return Handler


if __name__ == "__main__":
    port = 0
    if "--port" in sys.argv:
        idx = sys.argv.index("--port")
        port = int(sys.argv[idx + 1])

    db_conn = init_db()
    server = HTTPServer(("127.0.0.1", port), make_handler(db_conn))
    actual_port = server.server_address[1]
    print(f"LISTENING:127.0.0.1:{actual_port}", flush=True)
    server.serve_forever()
