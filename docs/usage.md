# Usage Guide

This guide explains how to run the NET CRAFTS network mapping script.

## Requirements

- Kali Linux or a compatible Linux environment.
- Python 3.
- Required system utilities used by the script, such as `ip`, `nmcli`, `arp-scan`, `whois` and `curl`.
- Permission to investigate the network being examined.

## Running the Script

Clone the repository:

```bash
git clone https://github.com/the-hacksmith/net-crafts.git
```

Enter the project directory:

```bash
cd net-crafts
```

Run the network mapping script:

```bash
sudo python3 src/netcrafts.py
```

## Adding a Trusted Device

To add a verified device to the trusted-device list:

```bash
sudo python3 src/netcrafts.py --trust MAC_ADDRESS --label DEVICE_NAME
```

Replace `MAC_ADDRESS` and `DEVICE_NAME` with the actual device details.

## Important Notes

- Run the script only on networks you own or have explicit permission to investigate.
- Review the script before executing it.
- Network discovery results may vary depending on the network configuration and device availability.
