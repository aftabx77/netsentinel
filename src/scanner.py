import json
import os
import subprocess
import sys
from datetime import datetime
from scapy.all import ARP, Ether, srp, conf
from utils import fix_ownership, is_private_ipv4

WHITELIST_FILE = "data/known_devices.json"
LOG_FILE = "logs/security_events.log"

def load_known_devices():
    if not os.path.exists(WHITELIST_FILE):
        return {}
    with open(WHITELIST_FILE, "r") as f:
        return json.load(f)

def save_known_devices(devices):
    with open(WHITELIST_FILE, "w") as f:
        json.dump(devices, f, indent=4)
    fix_ownership(WHITELIST_FILE)

def log_event(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    print(entry)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")
    fix_ownership(LOG_FILE)

def get_default_gateway():
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True)
        for line in out.splitlines():
            parts = line.split()
            if "via" in parts:
                gw = parts[parts.index("via") + 1]
                if is_private_ipv4(gw):
                    return gw
    except Exception:
        pass
    return None

def get_kernel_arp_cache():
    devices = {}
    try:
        output = subprocess.check_output(["ip", "neigh", "show"], text=True)
        for line in output.splitlines():
            parts = line.split()
            if "lladdr" in parts:
                ip = parts[0]
                if is_private_ipv4(ip):
                    mac = parts[parts.index("lladdr") + 1].lower()
                    devices[mac] = {"ip": ip, "mac": mac}
    except Exception:
        pass
    return devices

def scan_network(ip_range, iface=None):
    print(f"[*] Scanning local IPv4 subnet: {ip_range} (interface: {iface or conf.iface}) ...")
    gateway_ip = get_default_gateway()
    if gateway_ip:
        subprocess.run(["ping", "-c", "1", "-W", "1", gateway_ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    arp_request = ARP(pdst=ip_range)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    answered, _ = srp(broadcast / arp_request, timeout=2, iface=iface, verbose=False)

    found = get_kernel_arp_cache()
    for _, received in answered:
        ip = received.psrc
        if is_private_ipv4(ip):
            mac = received.hwsrc.lower()
            found[mac] = {"ip": ip, "mac": mac}

    return list(found.values())

def evaluate_devices(active_devices, baseline_mode=False):
    known = load_known_devices()

    if baseline_mode:
        for dev in active_devices:
            known[dev["mac"]] = {
                "last_ip": dev["ip"],
                "label": "Trusted Local Device",
                "first_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
        save_known_devices(known)
        log_event(f"BASELINE SAVED: {len(known)} local trusted device(s) recorded.")
        return

    for dev in active_devices:
        mac, ip = dev["mac"], dev["ip"]
        if mac not in known:
            log_event(f"ALERT [ROGUE DEVICE]: IP={ip} | MAC={mac}")
        else:
            log_event(f"OK [KNOWN DEVICE]: IP={ip} | MAC={mac}")

if __name__ == "__main__":
    subnet = sys.argv[1] if len(sys.argv) > 1 else "10.193.168.0/24"
    iface = sys.argv[2] if len(sys.argv) > 2 else "wlp108s0"
    devs = scan_network(subnet, iface=iface)
    evaluate_devices(devs, baseline_mode=not os.path.exists(WHITELIST_FILE))
