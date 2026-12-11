from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import sys
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "public"))


def read_public_file(name: str) -> str | None:
    # VULNERABLE: unsanitized os.path.join allows path traversal outside BASE_DIR (CWE-22)
    target_path = os.path.join(BASE_DIR, name)
    if not os.path.isfile(target_path):
        return None
    with open(target_path, "r", encoding="utf-8") as f:
        return f.read()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path != "/file":
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")
            return

        params = parse_qs(parsed.query)
        name = params.get("name", [""])[0]
        try:
            content = read_public_file(name)
            if content is None:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"File not found")
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(content.encode("utf-8"))
        except (ValueError, PermissionError) as exc:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(f"FORBIDDEN: {exc}".encode("utf-8"))
        except FileNotFoundError:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"File not found")
        except Exception as exc:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(f"ERROR: {exc}".encode("utf-8"))

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    port = 0
    if "--port" in sys.argv:
        idx = sys.argv.index("--port")
        port = int(sys.argv[idx + 1])

    server = HTTPServer(("127.0.0.1", port), Handler)
    actual_port = server.server_address[1]
    print(f"LISTENING:127.0.0.1:{actual_port}", flush=True)
    server.serve_forever()
