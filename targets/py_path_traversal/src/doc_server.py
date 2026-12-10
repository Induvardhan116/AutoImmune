import os
import sys

BASE_DIR = "/app/public"

def read_doc(filename: str) -> str:
    # VULNERABLE: unsanitized join permits directory traversal outside BASE_DIR (CWE-22)
    full_path = os.path.join(BASE_DIR, filename)
    with open(full_path, "r", encoding="utf-8") as f:
        return f.read().strip()

if __name__ == "__main__":
    req = sys.stdin.readline().strip()
    if req:
        try:
            print(read_doc(req))
        except Exception as exc:
            print(f"ERROR: {exc}")
            sys.exit(1)
