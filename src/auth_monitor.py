import os
import subprocess
from datetime import datetime
from utils import fix_ownership

LOG_FILE = "logs/security_events.log"
AUTH_LOG = "/var/log/auth.log"
FAILURE_THRESHOLD = 3

def log_event(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    print(entry)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")
    fix_ownership(LOG_FILE)

def read_recent_auth_events():
    if os.path.exists(AUTH_LOG):
        try:
            with open(AUTH_LOG, "r", errors="ignore") as f:
                return f.readlines()[-200:]
        except PermissionError:
            pass

    try:
        out = subprocess.check_output(
            ["journalctl", "-n", "200", "--no-pager"],
            stderr=subprocess.DEVNULL,
            text=True
        )
        return out.splitlines()
    except Exception:
        return []

def analyze_auth_logs():
    print("[*] Analyzing Ubuntu authentication logs for failed logins...")
    lines = read_recent_auth_events()

    failed_events = [
        line.strip() for line in lines
        if "authentication failure" in line.lower() or "failed password" in line.lower()
    ]

    count = len(failed_events)
    if count >= FAILURE_THRESHOLD:
        log_event(f"ALERT [AUTH ANOMALY]: {count} failed authentication attempts detected!")
    elif count > 0:
        log_event(f"WARNING [AUTH]: {count} failed login attempt(s) recorded (below threshold).")
    else:
        log_event("OK [AUTH]: No suspicious authentication failures in recent logs.")

if __name__ == "__main__":
    analyze_auth_logs()
