import json
import os
import socket
from datetime import datetime
from utils import fix_ownership, is_private_ipv4

WHITELIST_FILE = "data/known_devices.json"
LOG_FILE = "logs/security_events.log"

RISK_PORTS = {
    21: ("FTP", "HIGH - Unencrypted file transfer"),
    22: ("SSH", "MEDIUM - Remote shell access"),
    23: ("Telnet", "CRITICAL - Plaintext remote login"),
    53: ("DNS", "LOW - Domain Name Service"),
    80: ("HTTP", "MEDIUM - Unencrypted web traffic"),
    443: ("HTTPS", "LOW - Encrypted web traffic"),
    445: ("SMB", "HIGH - File sharing"),
    3389: ("RDP", "HIGH - Remote Desktop"),
    8080: ("HTTP-Proxy", "MEDIUM - Local web/admin panel")
}

def log_event(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    print(entry)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")
    fix_ownership(LOG_FILE)

def audit_host(ip):
    if not is_private_ipv4(ip):
        print(f"[!] Skipping non-private/non-IPv4 address for safety: {ip}")
        return []

    print(f"[*] Auditing local IPv4 host: {ip} ...")
    open_findings = []

    for port, (service, risk) in RISK_PORTS.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((ip, port))
        sock.close()

        if result == 0:
            open_findings.append((port, service, risk))
            log_event(f"PORT OPEN [{ip}:{port}] ({service}) -> Risk: {risk}")

    if not open_findings:
        log_event(f"CLEAN [{ip}]: No high-risk common ports exposed.")
    return open_findings

if __name__ == "__main__":
    targets = {"127.0.0.1"}
    if os.path.exists(WHITELIST_FILE):
        with open(WHITELIST_FILE, "r") as f:
            for info in json.load(f).values():
                if is_private_ipv4(info["last_ip"]):
                    targets.add(info["last_ip"])

    for target_ip in targets:
        audit_host(target_ip)
