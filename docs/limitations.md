# Project Limitations

This document describes the limitations identified during the NET CRAFTS investigation.

## 1. MAC Address Randomization

Some mobile devices use randomized or private MAC addresses.

This can cause a trusted device to appear as a new device, generating a false alert.

**Possible improvement:** Combine MAC address checking with device names or other stable identifiers.

## 2. Network Visibility

The investigation was limited to my own machine and the authorized Windows Mobile Hotspot network.

The upstream hostel router and devices belonging to other users were not actively scanned.

## 3. Shodan Results

Shodan returned no results for the investigated public IP address.

However, this does not conclusively prove that the network has no exposed services or security vulnerabilities.

## 4. DHCP Detection

The Python script initially inferred the DHCP server from the default route configuration.

The result was subsequently confirmed through packet capture by observing the DHCP ACK and Server-ID.

## 5. Future Improvements

- Improve device identification beyond MAC addresses.
- Add more reliable device inventory management.
- Improve detection and reporting of network changes.
- Extend the script with additional monitoring capabilities.

## Conclusion

Identifying these limitations helps establish what the project can currently achieve and what could be improved in future versions.
