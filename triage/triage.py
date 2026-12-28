"""Collect Wazuh monitor alerts, rank them and write a triage report."""
import base64
import getpass
import json
import os
import pathlib
import ssl
import urllib.request
from datetime import datetime

URL = "https://127.0.0.1:9200/_plugins/_alerting/monitors/alerts?size=100"
FOLDER = pathlib.Path(__file__).parent
HISTORY = FOLDER / "history.json"  # every alert this script has seen
REPORT = FOLDER / "report.md"

# What to check for each kind of alert
PLAYBOOK = {
    "spray": "Find the source, then check if any targeted account logged in successfully (4624).",
    "failed": "Check the targeted account and whether a successful logon (4624) followed.",
    "discovery": "Check which program started the commands and which user ran them.",
    "task": "Check the task name, what it runs and who created it. Remove it if unexpected.",
    "scan": "Identify the source, check which ports answered and whether a logon attempt followed.",
}


def fetch_alerts():
    # Use the password from the environment if set, otherwise ask. Never save it here.
    password = os.environ.get("WAZUH_PASSWORD") or getpass.getpass("Wazuh admin password: ")
    login = base64.b64encode(f"admin:{password}".encode()).decode()
    request = urllib.request.Request(URL, headers={"Authorization": "Basic " + login})

    # The lab uses a self-signed certificate; skip the check for this local tunnel only
    context = ssl._create_unverified_context()
    with urllib.request.urlopen(request, context=context) as response:
        return json.load(response)["alerts"]


def advice_for(name):
    for keyword, advice in PLAYBOOK.items():
        if keyword in name.lower():
            return advice
    return "No playbook entry yet. Investigate manually."


def update_history(history, alerts):
    # Alerts that are no longer returned have closed since the last run
    current = {alert["id"] for alert in alerts}
    for alert_id, entry in history.items():
        if alert_id not in current:
            entry["state"] = "CLOSED"

    for alert in alerts:
        state = "CLOSED" if alert["state"] == "COMPLETED" else alert["state"]
        history[alert["id"]] = {
            "name": alert["monitor_name"],
            "severity": int(alert["severity"]),
            "state": state,
            "start": alert["start_time"],  # milliseconds since 1970
        }


def build_report(history):
    # Open alerts first, then most serious (1 is highest), then newest
    entries = sorted(
        history.values(),
        key=lambda e: (e["state"] == "CLOSED", e["severity"], -e["start"]),
    )
    lines = [f"# Triage report, {datetime.now():%d %b %Y %H:%M}", ""]
    open_count = sum(e["state"] != "CLOSED" for e in entries)
    lines.append(f"Open: {open_count} | Closed: {len(entries) - open_count}")
    for e in entries:
        started = datetime.fromtimestamp(e["start"] / 1000)
        lines += [
            "",
            f"## [Severity {e['severity']}] {e['name']} - {e['state']}",
            f"- Started: {started:%d %b %H:%M}",
            f"- Next step: {advice_for(e['name'])}",
        ]
    return "\n".join(lines) + "\n"


def main():
    history = json.loads(HISTORY.read_text(encoding="utf-8")) if HISTORY.exists() else {}
    update_history(history, fetch_alerts())
    HISTORY.write_text(json.dumps(history, indent=2), encoding="utf-8")

    report = build_report(history)
    REPORT.write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
