# Investigation 02: Discovery command burst

**Alert:** Discovery command burst, severity 3, 27 Dec 2026, 22:56

## What happened
Four discovery commands were recorded at 22:55:55: whoami, net user,
ipconfig /all and systeminfo.

## Who and how
User oura9 ran them. All four were started by powershell.exe.

## Evidence
![Events](discovery-events.png)

## Verdict
The detection worked correctly. The activity was an authorised test that I ran
on my own laptop, so it was not a real threat.

## What I would do in a real case
A normal user and parent program are not proof that activity is safe, because
an account can be stolen. I would ask the user whether they ran these commands,
and check for unusual logons and other activity around the same time.

**MITRE ATT&CK:** T1033, T1087.001, T1016, T1082
