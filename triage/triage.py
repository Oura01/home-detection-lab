import base64
import getpass
import json
import os
import ssl
import urllib.request

URL = "https://127.0.0.1:9200/_plugins/_alerting/monitors/alerts?size=100"

# What to check for each kind of alert
PLAYBOOK = {
    "spray": "Find the source, then check if any targeted account logged in successfully (4624).",
    "failed": "Check the targeted account and whether a successful logon (4624) followed.",
    "discovery": "Check which program started the commands and which user ran them.",
    "task": "Check the task name, what it runs and who created it. Remove it if unexpected.",
}

# Use the password from the environment if set, otherwise ask. Never save it here.
password = os.environ.get("WAZUH_PASSWORD") or getpass.getpass("Wazuh admin password: ")
login = base64.b64encode(f"admin:{password}".encode()).decode()
request = urllib.request.Request(URL, headers={"Authorization": "Basic " + login})

# The lab uses a self-signed certificate; skip the check for this local tunnel only
context = ssl._create_unverified_context()

with urllib.request.urlopen(request, context=context) as response:
    data = json.load(response)

alerts = data["alerts"]
print("Alerts found:", len(alerts))

# Most serious first (1 is the highest severity)
alerts.sort(key=lambda alert: int(alert["severity"]))

for alert in alerts:
    name = alert["monitor_name"]
    print(f"[Severity {alert['severity']}] {name} - {alert['state']}")
    for keyword, advice in PLAYBOOK.items():
        if keyword in name.lower():
            print("  Next step:", advice)
