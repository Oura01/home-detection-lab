# Port scan detected

**MITRE ATT&CK (Discovery):** T1046

**Data source:** Suricata alerts (eve.json), collected by the Wazuh agent

**Logic:** one source starts 20 or more connections to the laptop within 60 seconds.
The Suricata rule is in [local.rules](../suricata/local.rules).

**Why it matters:** Attackers scan for open ports to find a way in.

**False positives:** Vulnerability scanners and network inventory tools.

**Limitation:** A slow scan stays under the threshold, and only traffic on the
lab network is watched.

**Test:** Scanned ports 1-200 of my own laptop from my own VM. The alert fired
on 28 Dec 2026.

![Alert](port-scan-alert.png)
