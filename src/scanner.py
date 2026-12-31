import json
import os
import subprocess
import sys
from datetime import datetime
from scapy.all import ARP, Ether, srp, conf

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

def log_event(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{timestamp}] {message}"
    print(entry)
    with open(LOG_FILE, "a") as f:
        f.write(entry + "\n")

def get_default_gateway():
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True)
        for line in out.splitlines():
            parts = line.split()
            if "via" in parts:
                return parts[parts.index("via") + 1]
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
                mac = parts[parts.index("lladdr") + 1].lower()
                devices[mac] = {"ip": ip, "mac": mac}
    except Exception:
        pass
    return devices

def scan_network(ip_range, iface=None):
    print(f"[*] Hybrid Scan on subnet: {ip_range} (interface: {iface or conf.iface}) ...")
    
    gateway_ip = get_default_gateway()
    if gateway_ip:
        print(f"[*] Pinging detected gateway: {gateway_ip}")
        subprocess.run(["ping", "-c", "1", "-W", "1", gateway_ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    arp_request = ARP(pdst=ip_range)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request
    answered, _ = srp(packet, timeout=2, iface=iface, verbose=False)

    found = get_kernel_arp_cache()
    for _, received in answered:
        mac = received.hwsrc.lower()
        found[mac] = {"ip": received.psrc, "mac": mac}

    return list(found.values())

def evaluate_devices(active_devices, baseline_mode=False):
    known = load_known_devices()

    if baseline_mode:
        for dev in active_devices:
            known[dev["mac"]] = {
                "last_ip": dev["ip"],
                "label": "Trusted Device",
                "first_seen": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
        save_known_devices(known)
        log_event(f"BASELINE SAVED: {len(known)} trusted devices recorded.")
        for mac, info in known.items():
            print(f"    -> Trusted: IP={info['last_ip']} | MAC={mac}")
        return

    if not active_devices:
        log_event("INFO: No active devices responded on this scan.")
        return

    for dev in active_devices:
        mac = dev["mac"]
        ip = dev["ip"]
        if mac not in known:
            log_event(f"ALERT [ROGUE DEVICE DETECTED]: IP={ip} | MAC={mac}")
        else:
            log_event(f"OK: Known device active -> IP={ip} | MAC={mac}")

if __name__ == "__main__":
    target_subnet = sys.argv[1] if len(sys.argv) > 1 else "10.193.168.0/24"
    interface = sys.argv[2] if len(sys.argv) > 2 else "wlp108s0"
    is_first_run = not os.path.exists(WHITELIST_FILE)
    
    devices = scan_network(target_subnet, iface=interface)
    evaluate_devices(devices, baseline_mode=is_first_run)
