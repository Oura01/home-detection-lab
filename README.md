# Home Detection Lab

A SIEM lab built at zero cost to simulate attacks, detect them and document the investigation.

## Setup
- Wazuh 5.0.0 server in VirtualBox (4 GB RAM)
- Windows 11 laptop as the monitored endpoint (Wazuh agent)
- NAT and host-only networking
- Sysmon for process creation events

```mermaid
flowchart LR
  A[Windows 11 endpoint] -->|logs| B[Wazuh server] --> C[Findings] --> D[Monitors] --> E[Alerts]
```

## Detections
| Rule | MITRE ATT&CK | Status |
|---|---|---|
| [Password guessing](rules/repeated-failed-logins.md) | T1110.001 | Fired in testing, re-tested after a field fix |
| [Password spraying](rules/password-spraying.md) | T1110.003 | Fired in testing |
| [Discovery command burst](rules/discovery-commands.md) | T1033, T1087.001, T1016, T1082 | Fired in testing |
| [Scheduled task created](rules/scheduled-task.md) | T1053.005 | Fired in testing |

## Alert triage script
[triage.py](triage/triage.py) collects alerts from Wazuh through an SSH tunnel,
ranks open alerts by severity and writes a report with the next check for each.
It keeps its own history, so alerts seen earlier stay listed as closed.

![Triage output](triage/triage-output.png.png)

Limitations: an alert that opens and closes between two runs is missed, it reads
at most 100 alerts, logs in as admin (a read-only account would be safer) and
skips certificate checks for the local tunnel.

## Investigations
- [Repeated failed logins](reports/01-brute-force.md)
- [Discovery command burst](reports/02-discovery-commands.md)

## Problems I solved
- My spraying rule missed the test because it counted the account making the attempts, not the target. I fixed the field.
- The dashboard would not start after a reboot. I found the indexer had failed and restarted it.
- I recovered a lost VM password through the boot menu.

## Safety
All tests ran only on my own machines, with test or made-up accounts.

## Next steps
More detections and more investigation reports.
