# Intégration Wazuh → Alertmanager (puis push Tower par le webhook existant). Appelée par integratord :
#   custom-alertmanager <fichier d'alerte JSON> <api_key (inutilisée)> <hook_url> ...
# Le niveau minimal (10) est filtré par <integration><level> dans ossec.conf. Bibliothèque standard seulement.
import json, sys, urllib.request
from datetime import datetime, timedelta, timezone

def _iso(t):
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def to_alertmanager(alert, now):
    rule = alert.get("rule", {})
    level = int(rule.get("level", 0))
    agent = (alert.get("agent") or {}).get("name", "wazuh-manager")
    srcip = (alert.get("data") or {}).get("srcip")
    desc = rule.get("description", "Wazuh alert")
    summary = f"{agent}: {desc}" + (f" (from {srcip})" if srcip else "")
    return [{
        "labels": {"alertname": "WazuhAlert", "severity": "critical" if level >= 12 else "warning",
                   "agent": agent, "rule_id": str(rule.get("id", "")), "category": "security"},
        "annotations": {"summary": summary,
                        "description": f"Wazuh rule {rule.get('id')} (level {level}) on {agent}. "
                                       + str(alert.get("full_log", ""))[:500]},
        "startsAt": _iso(now),
        # une alerte Wazuh est ponctuelle : Alertmanager la considère résolue au bout d'une heure
        "endsAt": _iso(now + timedelta(hours=1)),
    }]

def main(argv):
    alert_file, hook_url = argv[1], argv[3]
    with open(alert_file) as f:
        alert = json.load(f)
    body = json.dumps(to_alertmanager(alert, datetime.now(timezone.utc))).encode()
    req = urllib.request.Request(hook_url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        r.read()

if __name__ == "__main__":
    main(sys.argv)
