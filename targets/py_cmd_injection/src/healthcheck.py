import subprocess
import sys

def check_service(host: str) -> str:
    # VULNERABLE: shell=True allows command injection via metacharacters (CWE-78)
    cmd = f"printf 'PING_TARGET:%s' {host}"
    return subprocess.check_output(cmd, shell=True, text=True)

if __name__ == "__main__":
    target = sys.stdin.readline().strip()
    if target:
        print(check_service(target))
