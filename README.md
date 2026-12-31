# NetSentinel v1.0 — Autonomous Local Network & Host IDS

A lightweight, privacy-first **Network & Linux Host Intrusion Detection System (IDS)** built with Python and Linux system primitives. Designed to monitor local private IPv4 subnets for rogue devices, audit exposed TCP ports, and detect host-level authentication anomalies.

## Architecture & Core Modules

* **Master CLI (`src/main.py`):** Unified `argparse` command-line interface supporting `scan`, `audit`, `auth`, and `full` execution modes.
* **Hybrid Layer-2 Discovery (`src/scanner.py`):** Combines raw Ethernet/ARP broadcast packets (`scapy`) with Linux kernel neighbor tables (`ip neigh`) to detect active devices and flag unknown MAC addresses against a JSON baseline.
* **Privacy & Scope Guard (`src/utils.py`):** Enforces strict RFC-1918 private IPv4 validation (`ipaddress.is_private`) so scans never leak packets to public IPv4 or external IPv6 addresses, and restores non-root file ownership (`SUDO_UID`/`SUDO_GID`).
* **TCP Service Risk Auditor (`src/port_auditor.py`):** Probes local hosts for high-risk unencrypted services (Telnet, FTP, SMB, RDP, HTTP) using non-blocking TCP sockets.
* **Host Brute-Force Detector (`src/auth_monitor.py`):** Parses `/var/log/auth.log` and `systemd` journals to alert on repeated failed login or `sudo` attempts.

## Quick Start (Ubuntu / Debian)

1. Clone and set up virtual environment:
   `python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt`
2. Run full audit (Network + Ports + Host Logs):
   `sudo ./venv/bin/python src/main.py --mode full --subnet 10.193.168.0/24 --iface wlp108s0`
3. Run unprivileged host authentication audit only:
   `./venv/bin/python src/main.py --mode auth`

## Ethical & Privacy Disclaimer
This tool is engineered strictly for defensive monitoring and auditing of authorized local private networks (`RFC 1918`). Public IP scanning is programmatically blocked.
