import argparse
import json
import os
from scanner import scan_network, evaluate_devices, WHITELIST_FILE
from port_auditor import audit_host
from auth_monitor import analyze_auth_logs
from utils import is_private_ipv4

def banner():
    print("=" * 55)
    print("  NetSentinel v1.0 | Local Network & Host IDS")
    print("=" * 55)

def run_full_audit(subnet, iface):
    is_first_run = not os.path.exists(WHITELIST_FILE)
    devices = scan_network(subnet, iface=iface)
    evaluate_devices(devices, baseline_mode=is_first_run)

    targets = {"127.0.0.1"}
    if os.path.exists(WHITELIST_FILE):
        with open(WHITELIST_FILE, "r") as f:
            for info in json.load(f).values():
                if is_private_ipv4(info["last_ip"]):
                    targets.add(info["last_ip"])

    for ip in targets:
        audit_host(ip)

    analyze_auth_logs()

if __name__ == "__main__":
    banner()
    parser = argparse.ArgumentParser(description="NetSentinel: Privacy-Safe Local Network & Host Security Monitor")
    parser.add_argument("--mode", choices=["scan", "audit", "auth", "full"], default="full", help="Execution mode")
    parser.add_argument("--subnet", default="10.193.168.0/24", help="Target private IPv4 subnet")
    parser.add_argument("--iface", default="wlp108s0", help="Active network interface")
    args = parser.parse_args()

    if args.mode == "scan":
        devs = scan_network(args.subnet, iface=args.iface)
        evaluate_devices(devs, baseline_mode=not os.path.exists(WHITELIST_FILE))
    elif args.mode == "audit":
        audit_host("127.0.0.1")
    elif args.mode == "auth":
        analyze_auth_logs()
    else:
        run_full_audit(args.subnet, args.iface)
