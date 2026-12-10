from http.server import BaseHTTPRequestHandler, HTTPServer
import subprocess
import sys
from urllib.parse import parse_qs, urlparse


def run_ping_check(host: str) -> str:
    # VULNERABLE: shell=True allows OS command injection via HTTP query parameter (CWE-78)
    cmd = f"printf 'SERVICE_OK:%s' {host}"
    return subprocess.check_output(cmd, shell=True, text=True)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path != "/health":
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")
            return

        params = parse_qs(parsed.query)
        host = params.get("host", ["localhost"])[0]
        try:
            output = run_ping_check(host)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(output.encode("utf-8"))
        except Exception as exc:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(f"ERROR: {exc}".encode("utf-8"))

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    if "--serve" in sys.argv:
        server = HTTPServer(("0.0.0.0", 9000), Handler)
        server.serve_forever()
    else:
        target = sys.stdin.readline().strip()
        if target:
            print(run_ping_check(target))
