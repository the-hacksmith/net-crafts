#!/usr/bin/env python3
# =============================================================================
# Project   : NET CRAFTS - Phase 1 (Network Mapping)
# Student   : Mudrik Mohamed Rashid
# Student ID: s324
# Class/Unit: University_of_Dodoma  (Intro to Cyber, XE101)
# Lecturer  : Daniel Ngondya
# Purpose   : Map my own network (my Kali machine + the Windows hotspot I am
#             connected to) and show every device, with IP/MAC partially hidden.
# Run with  : sudo python3 netcrafts.py
# Scope     : Only my own hotspot subnet is scanned (with the owner's consent).
#             The hostel router and other rooms are NEVER scanned.
# Credits   : Only Python standard library + system tools (ip, arp-scan, whois).
#             OUI database: IEEE, downloaded with Kali's `get-oui`.
# =============================================================================

import argparse
import glob
import ipaddress
import json
import os
import re
import socket
import subprocess
import urllib.request

# -----------------------------------------------------------------------------
# MANUAL DATA: things Kali cannot see because they are on the OTHER side of my
# friend's PC. I took them from his `ipconfig /all` (screenshot in the PDF).
# -----------------------------------------------------------------------------
HOSTEL_ROUTER_INTERNAL = "192.168.0.1"   # hostel router (gateway/DHCP/DNS upstream)

# Names from the Windows "Mobile hotspot" connected-devices list.
# Key = MAC address (lowercase). Used when automatic name lookup fails.
KNOWN_NAMES = {
    "70:cd:0d:3e:82:fd": "kali",
    "36:f6:4b:54:48:72": "AHDEZ-4US-005 (hotspot PC)",
    "58:02:05:d5:f2:3c": "DESKTOP-HF9ACR0",
}

OUI_FILE = "/usr/share/arp-scan/ieee-oui.txt"

# CREATIVITY (my own idea): the trusted-device list used by the Unknown Device
# Alert. It is saved next to the script so I can edit it without touching code.
TRUSTED_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "trusted_devices.json")


# ------------------------------------------------------------------ helpers --
def run(cmd, timeout=20):
    """Run a command and return its output as text ('' if it fails)."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def is_private(ip):
    return ipaddress.ip_address(ip).is_private


def mask_ip(ip):
    """Show an IP partially: 192.168.137.xxx (private) or 197.250.xxx.xxx (public)."""
    p = ip.split(".")
    keep = 3 if is_private(ip) else 2
    return ".".join(p[:keep] + ["xxx"] * (4 - keep))


def mask_mac(mac):
    """Show only the first 3 bytes (the vendor part): 70:cd:0d:xx:xx:xx"""
    return ":".join(mac.lower().split(":")[:3] + ["xx"] * 3)


# ---------------------------------------------------------------- 1.2 vendor --
_oui_cache = {}

def load_oui():
    """Read the IEEE file: each line is 'OUI<TAB>Vendor' (OUI = first 6 hex digits)."""
    if _oui_cache:
        return _oui_cache
    try:
        with open(OUI_FILE, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "\t" in line and not line.startswith("#"):
                    oui, vendor = line.rstrip("\n").split("\t", 1)
                    _oui_cache[oui.upper()] = vendor
    except OSError:
        pass
    return _oui_cache


def lookup_vendor(mac):
    """Return the vendor of a MAC. Detect virtual (locally administered) MACs."""
    first_byte = int(mac.split(":")[0], 16)
    if first_byte & 0b10:  # bit 1 set = locally administered = software-made MAC
        return "Virtual (locally admin.)"
    oui = mac.upper().replace(":", "")[:6]
    return load_oui().get(oui, "Not found in OUI database")


# ------------------------------------------------- 1.1 / 1.3 / 1.5 local info --
def get_default_route():
    """Parse 'default via <gateway> dev <iface>' from `ip route`."""
    out = run(["ip", "-4", "route", "show", "default"])
    m = re.search(r"default via (\S+) dev (\S+)(.*)", out)
    if not m:
        return None, None, False
    return m.group(1), m.group(2), "proto dhcp" in m.group(3)


def get_iface_ip(iface):
    out = run(["ip", "-4", "-o", "addr", "show", "dev", iface])
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out)
    return (m.group(1), m.group(2)) if m else (None, None)


def get_mac(iface):
    try:
        with open(f"/sys/class/net/{iface}/address") as f:
            return f.read().strip().lower()
    except OSError:
        return None


def get_dns_servers():
    servers = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                if line.startswith("nameserver"):
                    servers.append(line.split()[1])
    except OSError:
        pass
    return servers


def get_dhcp_server(gateway, via_dhcp):
    """
    The DHCP server IP is stored in the DHCP lease file. We try NetworkManager
    and dhclient lease files first; if none is readable we infer it.
    """
    patterns = [
        (r"SERVER_ADDRESS=(\S+)", "/var/lib/NetworkManager/*.lease"),
        (r"dhcp-server-identifier (\S+?);", "/var/lib/dhcp/*.leases"),
    ]
    for regex, path_glob in patterns:
        for path in glob.glob(path_glob):
            try:
                with open(path, errors="ignore") as f:
                    m = re.search(regex, f.read())
                if m:
                    return m.group(1), "from lease file"
            except OSError:
                continue
    if via_dhcp:
        return gateway, "inferred (route was learned via DHCP from the gateway)"
    return "Unknown", "not found"


# --------------------------------------------------- 1.3 / 1.6 public IP, ISP --
def get_public_ip():
    for url in ("https://ifconfig.me/ip", "https://api.ipify.org"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
            with urllib.request.urlopen(req, timeout=8) as r:
                ip = r.read().decode().strip()
            ipaddress.ip_address(ip)  # make sure it really is an IP
            return ip
        except (OSError, ValueError):
            continue
    return None


def get_isp(public_ip):
    """Ask WHOIS who owns the block that contains my public IP."""
    out = run(["whois", public_ip], timeout=25)
    info = {}
    for key in ("org-name", "OrgName", "descr", "netname", "country"):
        m = re.search(rf"^{key}:\s*(.+)$", out, re.M | re.I)
        if m and key.lower() not in info:
            info[key.lower()] = m.group(1).strip()
    org = info.get("org-name") or info.get("orgname") or info.get("descr") or "Unknown"
    return org, info.get("netname", "?"), info.get("country", "?")


# ------------------------------------------------------ discovery of devices --
def arp_scan(iface, rounds=3):
    """
    ARP-scan my hotspot subnet several times and merge the results.
    One scan is not enough: Wi-Fi devices in power-save mode miss some requests.
    ARP only asks 'who has this IP?'. It does not probe ports.
    """
    found = {}
    for _ in range(rounds):
        out = run(["arp-scan", "--interface", iface, "--localnet",
                   "--interval=50", "--retry=2"], timeout=60)
        for ip, mac in re.findall(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})", out, re.M):
            found[ip] = mac.lower()
    return found


def read_neighbors(iface):
    """Read the kernel's neighbour (ARP) table: free, passive extra source."""
    found = {}
    out = run(["ip", "neigh", "show", "dev", iface])
    for ip, mac in re.findall(r"^(\d+\.\d+\.\d+\.\d+) .*lladdr ([0-9a-f:]{17})", out, re.M):
        found[ip] = mac.lower()
    return found


# ------------------------------------------------------------- 1.4 names -----
def get_name(ip, mac):
    """Try the hotspot's DNS (reverse lookup); fall back to my manual list."""
    try:
        name = socket.gethostbyaddr(ip)[0].replace(".mshome.net", "")
        if name:
            return name
    except OSError:
        pass
    return KNOWN_NAMES.get(mac, "Unknown")


# ----------------------------------------------------------------- printing --
def section(title):
    print("\n" + "=" * 70 + f"\n {title}\n" + "=" * 70)


# ------------------------------------------- CREATIVITY: unknown device alert --
# Idea: a security analyst must know every device that SHOULD be on the network.
# Anything not on that allowlist is a possible rogue device and gets an ALERT.
def save_trusted(trusted):
    with open(TRUSTED_FILE, "w") as f:
        json.dump(trusted, f, indent=2)


def load_trusted():
    """Load the allowlist {mac: name}. First run: create it from my known devices."""
    if not os.path.exists(TRUSTED_FILE):
        save_trusted(KNOWN_NAMES)  # baseline = the devices I already verified
    try:
        with open(TRUSTED_FILE) as f:
            return {m.lower(): n for m, n in json.load(f).items()}
    except (OSError, ValueError):
        return dict(KNOWN_NAMES)  # corrupted file: fall back to the built-in list


def is_random_mac(mac):
    """Phones often use a random 'private' MAC (locally administered bit set)."""
    return bool(int(mac.split(":")[0], 16) & 0b10)


def main():
    parser = argparse.ArgumentParser(description="Net Crafts - home network mapper")
    parser.add_argument("--trust", metavar="MAC",
                        help="add a MAC address to the trusted list, then exit")
    parser.add_argument("--label", default="Added manually",
                        help="name to store with --trust")
    args = parser.parse_args()

    if args.trust:
        if not re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", args.trust):
            print("[!] MAC must look like aa:bb:cc:dd:ee:ff")
            return
        trusted = load_trusted()
        trusted[args.trust.lower()] = args.label
        save_trusted(trusted)
        print(f"[+] Trusted: {mask_mac(args.trust)} ({args.label})")
        return

    if os.geteuid() != 0:
        print("[!] Run with sudo, otherwise arp-scan cannot send packets.")

    gateway, iface, via_dhcp = get_default_route()
    if not iface:
        print("[!] No default route found. Are you connected to a network?")
        return

    my_ip, prefix = get_iface_ip(iface)
    my_mac = get_mac(iface)
    wireless = os.path.isdir(f"/sys/class/net/{iface}/wireless")
    link = "Wireless (Wi-Fi)" if wireless else "Cable (Ethernet)"
    dns = get_dns_servers()
    dhcp, dhcp_note = get_dhcp_server(gateway, via_dhcp)
    public_ip = get_public_ip()

    # ---- 1.1 + 1.2 + 1.4 + 1.7 : build the device list ----------------------
    devices = {my_ip: my_mac}
    devices.update(arp_scan(iface))
    devices.update(read_neighbors(iface))

    trusted = load_trusted()  # allowlist for the unknown-device alert

    section("1.1 / 1.2 / 1.4 / 1.7  DEVICES ON MY NETWORK")
    print(f"{'#':<3}{'NAME':<24}{'IP':<16}{'MAC':<18}{'VENDOR':<25}{'LINK':<10}{'STATUS'}")
    print("-" * 100)
    for n, ip in enumerate(sorted(devices, key=ipaddress.ip_address), 1):
        mac = devices[ip]
        # My own interface is checked directly; hotspot clients are Wi-Fi by design
        # (Windows Mobile Hotspot only serves Wi-Fi clients).
        dev_link = "Wireless" if (ip != my_ip or wireless) else "Cable"
        role = " [gw]" if ip == gateway else (" [me]" if ip == my_ip else "")
        status = "OK" if mac in trusted else "ALERT"
        print(f"{n:<3}{(get_name(ip, mac) + role):<24}{mask_ip(ip):<16}"
              f"{mask_mac(mac):<18}{lookup_vendor(mac):<25}{dev_link:<10}{status}")

    # ---- CREATIVITY: unknown device alert ------------------------------------
    section("UNKNOWN DEVICE ALERT (my own addition)")
    unknown = [ip for ip, mac in devices.items() if mac not in trusted]
    for ip in unknown:
        mac = devices[ip]
        print(f"[!] ALERT: unknown device {mask_ip(ip)} | {mask_mac(mac)} | {lookup_vendor(mac)}")
        if is_random_mac(mac):
            print("    Note: random/private MAC (common on phones), verify manually.")
    if unknown:
        print("    Action: ask the owner. If it is legitimate, trust it with:")
        print("    sudo python3 netcrafts.py --trust <MAC> --label <name>")
    else:
        print("[OK] All devices found are on the trusted list.")
    offline = [name for mac, name in trusted.items() if mac not in devices.values()]
    for name in offline:
        print(f"[i] Trusted device not seen this scan (offline?): {name}")

    # ---- 1.3 router IPs ------------------------------------------------------
    section("1.3  ROUTER (INTERNAL AND EXTERNAL IP)")
    print(f"Internal IP of my gateway (friend's PC hotspot): {mask_ip(gateway)}")
    print(f"Internal IP of hostel router (upstream, manual) : {mask_ip(HOSTEL_ROUTER_INTERNAL)}")
    print(f"External (public) IP seen by the Internet       : "
          f"{mask_ip(public_ip) if public_ip else 'Unavailable'}")

    # ---- 1.5 DNS + DHCP ------------------------------------------------------
    section("1.5  DNS AND DHCP")
    print(f"DNS server(s) : {', '.join(mask_ip(d) for d in dns) or 'Unknown'}")
    print(f"DHCP server   : {mask_ip(dhcp) if dhcp != 'Unknown' else dhcp}  ({dhcp_note})")
    print(f"Upstream DHCP/DNS (hostel router, manual): {mask_ip(HOSTEL_ROUTER_INTERNAL)}")

    # ---- 1.6 ISP -------------------------------------------------------------
    section("1.6  INTERNET SERVICE PROVIDER (via WHOIS)")
    if public_ip:
        org, netname, country = get_isp(public_ip)
        print(f"ISP / Owner : {org}")
        print(f"Net name    : {netname}")
        print(f"Country     : {country}")
    else:
        print("Could not get public IP, so ISP lookup was skipped.")

    print("\n[+] Done. IPs and MACs above are partially hidden on purpose.")


if __name__ == "__main__":
    main()
