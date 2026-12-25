# Project Findings

This document summarizes the key findings from the NET CRAFTS network mapping and external intelligence investigation.

## 1. Network Structure

- The investigated network used a double NAT configuration.
- A Windows PC running Mobile Hotspot acted as the gateway for connected devices.
- The hotspot PC also provided DHCP and DNS services to the connected devices.
- All identified devices communicated through wireless connections.

## 2. Device Discovery

- Successfully identified devices connected to the authorized hotspot network.
- Collected IP addresses, MAC addresses and available vendor information.
- Identified virtual and randomized MAC addresses during the investigation.

## 3. External Intelligence

- WHOIS investigation identified Vodacom Tanzania Ltd as the registered owner of the public IP address block.
- Shodan returned no results for the investigated public IP address.
- A lack of Shodan results does not necessarily prove that a network has no security exposure.

## 4. Network Traffic Analysis

Three protocols were observed:

| Protocol | Port | Observation |
|---|---|---|
| DNS | UDP 53 | Domain name queries were visible. |
| DHCP | UDP 67/68 | IP configuration and DHCP server information were observed. |
| HTTPS | TCP 443 | Traffic was encrypted and application content was not readable. |

## 5. Unknown Device Detection

- Implemented a trusted-device allowlist using `trusted_devices.json`.
- The script generated an alert when an unrecognized device was detected.
- Verified devices could be added to the trusted list.
- Randomized MAC addresses were identified as a limitation that could cause false alerts.

## 6. Key Lessons

- Understanding network topology and double NAT.
- Identifying gateway, DHCP and DNS roles.
- Using WHOIS and Shodan for external intelligence.
- Observing network protocols using tcpdump.
- Automating network discovery with Python.
- Applying ethical boundaries during network investigations.

## 7. Conclusion

The project demonstrated practical network mapping, external intelligence gathering, traffic analysis and basic trusted-device monitoring within an authorized network environment.
