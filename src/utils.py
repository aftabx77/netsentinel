import ipaddress
import os

def fix_ownership(filepath):
    """Restore file ownership to the regular user when executed via sudo."""
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if sudo_uid and sudo_gid and os.path.exists(filepath):
        os.chown(filepath, int(sudo_uid), int(sudo_gid))

def is_private_ipv4(ip_str):
    """Privacy & Safety Guard: Allow only local private IPv4 addresses."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.version == 4 and ip_obj.is_private
    except ValueError:
        return False
