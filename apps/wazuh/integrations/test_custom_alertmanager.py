# Test de l'intégration Wazuh → Alertmanager. Lancer : python3 -I apps/wazuh/integrations/test_custom_alertmanager.py
import importlib.util, json, os, sys, tempfile, threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cam", os.path.join(here, "custom-alertmanager.py"))
cam = importlib.util.module_from_spec(spec); spec.loader.exec_module(cam)
to_alertmanager = cam.to_alertmanager

NOW = datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc)
a = {"rule": {"level": 12, "id": "5763", "description": "sshd: brute force"}, "agent": {"name": "laptop"},
     "data": {"srcip": "203.0.113.9"}, "timestamp": "2026-12-21T10:00:00.000+0000"}
out = to_alertmanager(a, NOW)
assert out[0]["labels"] == {"alertname": "WazuhAlert", "severity": "critical", "agent": "laptop", "rule_id": "5763", "category": "security"}, out[0]["labels"]
assert "203.0.113.9" in out[0]["annotations"]["summary"] and "sshd: brute force" in out[0]["annotations"]["summary"]
assert out[0]["endsAt"] == "2026-12-21T11:00:00Z", out[0]["endsAt"]   # NOW + 1 h
assert to_alertmanager({**a, "rule": {**a["rule"], "level": 10}}, NOW)[0]["labels"]["severity"] == "warning"
# alerte sans agent ni data (événements du manager lui-même)
m = to_alertmanager({"rule": {"level": 10, "id": "1", "description": "x"}}, NOW)[0]
assert m["labels"]["agent"] == "wazuh-manager" and "x" in m["annotations"]["summary"]

# main() : lit le fichier d'alerte passé par integratord et POSTe le JSON à hook_url
got = []
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        got.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with tempfile.NamedTemporaryFile("w", suffix=".alert", delete=False) as f:
    json.dump(a, f)
cam.main(["custom-alertmanager", f.name, "", f"http://127.0.0.1:{srv.server_port}/api/v2/alerts"])
srv.shutdown(); os.unlink(f.name)
assert got and got[0][0] == "/api/v2/alerts" and got[0][1][0]["labels"]["rule_id"] == "5763", got
print("OK")
