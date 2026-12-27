# Password spraying (MITRE T1110.003)

**Logic:** alert when 5 or more different target accounts fail to log in on one machine within 5 minutes.
**Data:** Windows Event ID 4625, via Wazuh findings
**Schedule:** every 1 minute
**Severity:** 2 (High)

**Query (key part)**
```json
"by_machine": {
  "terms": { "field": "wazuh.agent.name" },
  "aggregations": { "accounts": { "cardinality": { "field": "user.target.name" } } }
}
```

**Trigger condition**
```java
for (b in ctx.results[0].aggregations.by_machine.buckets) {
  if (b.accounts.value >= 5) { return true; }
}
return false;
```

**Tested:** one wrong password against five made-up account names; the alert fired.

**What went wrong first:** the rule counted `user.name`, which was the account making the attempts, not the account targeted. It saw 1 account instead of 5. I checked the event fields and changed it to `user.target.name`.

**Limitation:** an attacker who tries accounts slowly, more than 5 minutes apart, can avoid this rule.

## Alert evidence
![Password spraying alert](../password-spraying-alert.png.png)
