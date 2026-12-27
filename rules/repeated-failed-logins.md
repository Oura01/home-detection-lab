# Repeated failed logins (MITRE T1110.001, password guessing)

**Logic:** alert when one account on one machine has 5 or more failed logins in 5 minutes.
**Data:** Windows Event ID 4625, via Wazuh findings (`event.action: authentication-failure`)
**Schedule:** every 1 minute
**Severity:** 2 (High)

**Trigger condition**
```java
for (b in ctx.results[0].aggregations.by_account.buckets) {
  if (b.doc_count >= 5) { return true; }
}
return false;
```

**Tested:** 6 wrong-password attempts on a test account; the trigger fired.
**False positives:** a user repeatedly mistyping, or a script using an old password.
**Gap:** does not catch password spraying (one password across many accounts).
**Fix applied:** now groups by `user.target.name` instead of `user.name`. Linux events may lack this field.

## Alert evidence
![Failed logins alert](failed-logins-alert.png)
