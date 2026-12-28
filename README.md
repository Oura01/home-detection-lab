# Home Detection Lab

A SIEM and network detection lab built at zero cost. I simulate attacks on my own
machines, detect them and document the investigation.

## Architecture
```mermaid
flowchart LR
  subgraph Laptop [Windows 11 laptop]
    W[Windows event logs]
    S[Sysmon]
    N[Suricata]
    A[Wazuh agent]
  end
  subgraph VM [Wazuh 5.0 server in VirtualBox]
    E[Events] --> M[Monitors] --> L[Alerts]
  end
  W --> A
  S --> A
  N --> A
  A --> E
  L --> T[Python triage report]
```

## Detections
| Rule | MITRE ATT&CK | Data source | Sigma |
|---|---|---|---|
| [Password guessing](rules/repeated-failed-logins.md) | T1110.001 | Windows Security | [yml](sigma/password_guessing.yml) |
| [Password spraying](rules/password-spraying.md) | T1110.003 | Windows Security | [yml](sigma/password_spraying.yml) |
| [Discovery command burst](rules/discovery-commands.md) | T1033, T1087.001, T1016, T1082 | Sysmon | [yml](sigma/discovery_burst.yml) |
| [Scheduled task created](rules/scheduled-task.md) | T1053.005 | Sysmon | [yml](sigma/scheduled_task.yml) |
| [Port scan](rules/port-scan.md) | T1046 | Suricata | [Suricata rule](suricata/local.rules) |

All five fired in testing. The monitors run in Wazuh; the Sigma files describe the
same logic in a portable format.

## Investigations
- [Repeated failed logins](reports/01-brute-force.md)
- [Discovery command burst](reports/02-discovery-commands.md)

## Alert triage script
[triage.py](triage/triage.py) collects alerts from Wazuh through an SSH tunnel,
ranks open alerts by severity and writes a report with the next check for each.
It keeps its own history, so alerts seen earlier stay listed as closed.

![Triage output](triage/triage-output.png.png)

## Automatic checks
GitHub Actions loads every Sigma rule and checks the script's syntax on each change.

## Problems I solved
- My spraying rule missed the test because it counted the account making the attempts, not the target.
- Suricata events did not appear in Wazuh until I enabled the Suricata integration.
- The dashboard would not start after a reboot because the indexer had failed.
- I recovered a lost VM password through the boot menu.

## Limitations
- One laptop and a 4 GB server VM, so this is a learning lab rather than production.
- Suricata is started by hand.
- The triage script misses alerts that open and close between two runs, logs in as
  admin and skips certificate checks for the local tunnel.

## Safety
All tests ran only on my own machines, with test or made-up accounts.
