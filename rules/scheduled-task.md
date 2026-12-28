# Scheduled task created

**MITRE ATT&CK (Persistence):** T1053.005

**Data source:** Sysmon Event ID 1 (process creation)

**Logic:** schtasks.exe run with /create, at least once in 5 minutes.

**Why it matters:** Attackers create scheduled tasks so their program starts
again after a restart or logon.

**False positives:** Software installers, updaters and administrators also
create scheduled tasks.

**Limitation:** Only catches schtasks.exe. A task created with PowerShell's
Register-ScheduledTask or in the Task Scheduler window is not detected.

**Test:** Created a harmless task on my own laptop and deleted it afterwards.
The alert fired on 28 Dec 2026.

![Alert](task-alert.png)
