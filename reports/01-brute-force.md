# Investigation: repeated failed logins (brute force simulation)

- **What happened:** 5 failed logins against the local test account `labtest`.
- **When:** 27 Dec 2026, around 16:56, within 2 minutes
- **Source account:** analyst-account
- **Target account:** labtest
- **Event ID:** 4625 (logon failure)
- **Successful login afterwards:** none found
- **MITRE technique:** T1110 (Brute Force)
- **Verdict:** True positive, authorised test. I made the wrong-password attempts myself.
- **Action:** Closed, no escalation.
- **If unexpected:** Find out who made the attempts and from where, disable or lock the target account, reset its password, check other accounts for the same pattern and escalate.
