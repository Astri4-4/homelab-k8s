#!/usr/bin/env python3
"""Write the SideStore/AltStore source for Tower Control. Usage: make_source.py VERSION BUILD IPA_URL IPA_PATH OUT"""
import json, os, sys
from datetime import datetime, timezone

version, build, url, ipa, out = sys.argv[1:6]
assert version.count(".") == 2 and build.isdigit() and url.startswith("https://") and os.path.getsize(ipa) > 0
raw = "https://raw.githubusercontent.com/Astri4-4/homelab-k8s/master/ios"
desc = "Control tower for the Talos homelab: node hardware, pod metrics, alerts and live logs (Prometheus + Elasticsearch). Needs the home network or the VPN."
ver = {"version": version, "buildVersion": build, "date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
       "localizedDescription": f"Build {build}", "downloadURL": url, "size": os.path.getsize(ipa), "minOSVersion": "16.0"}
app = {"name": "Tower Control", "bundleIdentifier": "fr.sachaguerin.towercontrol", "developerName": "homelab",
       "subtitle": "Homelab metrics & logs", "localizedDescription": desc, "iconURL": f"{raw}/icon.png", "tintColor": "#338ced",
       "category": "utilities", "versions": [ver],
       # legacy single-version fields, still read by older AltStore/SideStore clients
       "version": version, "versionDate": ver["date"], "versionDescription": ver["localizedDescription"], "downloadURL": url, "size": ver["size"],
       "appPermissions": {"entitlements": ["aps-environment"], "privacy": {"NSLocalNetworkUsageDescription": "Reach the homelab on the local network."}}}
source = {"name": "Tower Control", "identifier": "fr.sachaguerin.towercontrol.source", "subtitle": "Homelab control tower",
          "description": desc, "iconURL": f"{raw}/icon.png", "website": "https://github.com/Astri4-4/homelab-k8s", "tintColor": "#338ced",
          "apps": [app], "news": []}
with open(out, "w") as f:
    json.dump(source, f, indent=2)
    f.write("\n")
