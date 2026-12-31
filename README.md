<div align="center">

# NetSentinel

**Autonomous Local Network & Linux Host Intrusion Detection System (IDS)**

[![Release](https://shields.io)](https://github.com)
[![Python](https://shields.io)](https://python.org)
[![Platform](https://shields.io)](https://ubuntu.com)
[![Security](https://shields.io)](#privacy--security-architecture)
[![License](https://shields.io)](LICENSE)

*Lightweight, privacy-first defensive security CLI for rogue device discovery, TCP service risk auditing, and host authentication anomaly detection.*

[Architecture](#system-architecture) • [Core Modules](#core-modules) • [Quick Start](#quick-start) • [CLI Usage](#cli-usage) • [Engineering Decisions](#engineering-decisions)

</div>

---

## Overview

Small offices, home labs, and edge networks frequently suffer from zero visibility into connected devices and exposed services, while enterprise SIEM/SOC suites are too heavy for lightweight Linux hosts. **NetSentinel** solves this by unifying Layer-2 network discovery, TCP socket port auditing, and Linux authentication log analysis into a single modular Python CLI.

---

## System Architecture

```text
                       ┌───────────────────────────────────────┐
                       │           src/main.py (CLI)           │
                       │      Unified argparse Controller      │
                       └───────────────────┬───────────────────┘
                                           │
             ┌─────────────────────────────┼─────────────────────────────┐
             │                             │                             │
             ▼                             ▼                             ▼
┌─────────────────────────┐   ┌─────────────────────────┐   ┌─────────────────────────┐
│     src/scanner.py      │   │   src/port_auditor.py   │   │   src/auth_monitor.py   │
│  Hybrid ARP Broadcast   │   │  Non-Blocking TCP Risk  │   │  auth.log & journalctl  │
│  + Kernel Cache Parser  │   │   & Service Evaluator   │   │  Brute-Force Detector   │
└────────────┬────────────┘   └────────────┬────────────┘   └────────────┬────────────┘
             │                             │                             │
             └─────────────────────────────┼─────────────────────────────┘
                                           │
                                           ▼
                       ┌───────────────────────────────────────┐
                       │             src/utils.py              │
                       │  RFC-1918 IPv4 Guard & UID Restorer   │
                       └───────────────────────────────────────┘
```

---

## Core Modules

| Module | Layer / Scope | Technical Implementation | Security Purpose |
| :--- | :--- | :--- | :--- |
| **`src/scanner.py`** | Data Link (Layer 2) | Raw Ethernet/ARP frames (`scapy`) + Linux `ip neigh` fallback | Detects active LAN devices even under AP/client isolation and flags unknown MAC addresses |
| **`src/port_auditor.py`** | Transport (Layer 4) | Non-blocking TCP `connect_ex` probes with severity mapping | Identifies exposed plaintext/high-risk services (`Telnet`, `FTP`, `SMB`, `RDP`, `HTTP`) |
| **`src/auth_monitor.py`** | Host OS Logs | `/var/log/auth.log` & `systemd` `journalctl` parser | Tracks failed `SSH`/`sudo` authentication spikes against a configurable threshold |
| **`src/utils.py`** | Safety & OS Control | `ipaddress` RFC-1918 validation + `SUDO_UID`/`SUDO_GID` restore | Blocks external/IPv6 scanning and prevents `root` file-lock issues across runs |

---

## Quick Start

### 1. Clone & Configure Virtual Environment
```bash
git clone https://github.com
cd netsentinel
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Run Full Security Audit (Network + Ports + Host Logs)
```bash
sudo ./venv/bin/python src/main.py --mode full --subnet 10.193.168.0/24 --iface wlp108s0
```

### 3. Run Unprivileged Host Log Audit Only
```bash
./venv/bin/python src/main.py --mode auth
```

---

## CLI Usage

```text
usage: main.py [-h] [--mode {scan,audit,auth,full}] [--subnet SUBNET] [--iface IFACE]

NetSentinel: Privacy-Safe Local Network & Host Security Monitor

options:
  -h, --help                    Show help message and exit
  --mode {scan,audit,auth,full} Execution mode (default: full)
  --subnet SUBNET               Target private IPv4 subnet (CIDR notation)
  --iface IFACE                 Active wireless/ethernet interface name
```

---

## Engineering Decisions

* **Hybrid Discovery for Mobile/Isolated Networks:** Standard ARP broadcasts can be dropped on networks with client isolation enabled. NetSentinel pings the dynamically resolved default gateway (`ip route`) and merges kernel ARP neighbor entries (`ip neigh`) with raw `scapy` responses.
* **Privacy & Scope Enforcement:** Dual-stack networks often assign public IPv6 addresses to local gateways. `utils.is_private_ipv4()` strictly enforces RFC-1918 boundaries (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), ensuring zero packets ever leave the authorized local network.
* **Privilege Separation Hygiene:** Raw Layer-2 socket injection requires `CAP_NET_RAW` (`sudo`), which normally leaves output logs owned by `root`. NetSentinel automatically restores ownership to `SUDO_UID` so subsequent unprivileged audits run without `PermissionError`.

---

## Disclaimer

This software is built strictly for educational purposes and authorized defensive monitoring of private local networks. Unauthorized scanning of external networks is prohibited and programmatically blocked.
