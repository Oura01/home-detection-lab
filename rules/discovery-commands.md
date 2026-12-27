# Discovery command burst

**MITRE ATT&CK (Discovery):** T1033 (whoami), T1087.001 (net user),
T1016 (ipconfig), T1082 (systeminfo)

**Data source:** Sysmon Event ID 1 (process creation)

**Logic:** 3 or more different discovery tools on one machine within 5 minutes.

**Why it matters:** Attackers need to learn about a system before going further.

**False positives:** Technicians troubleshooting a problem, or someone checking
a computer's details, for example before buying it.

**Limitation:** An attacker can avoid the rule by waiting a few minutes between
commands, running only two of them, or using a tool that is not on the list,
such as PowerShell's Get-ComputerInfo.

**Test:** Ran the four commands on my own laptop. The alert fired on 27 Dec 2026.

![Alert](discovery-alert.png.png)
