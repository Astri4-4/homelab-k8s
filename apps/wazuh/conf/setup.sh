#!/bin/sh
# Config Wazuh qui vit dans l'API (groupes, agent.conf) ou dans l'indexer (ISM) : réappliquée toutes les heures depuis git.
# Idempotent : un groupe ou une politique déjà là n'est pas une erreur.
set -eu
API=https://wazuh-manager:55000
IDX=https://indexer:9200
T=$(curl -sfk -u "$API_USER:$API_PASS" -X POST "$API/security/user/authenticate?raw=true")
for f in /groups/*.conf; do
  g=$(basename "$f" .conf)
  curl -sk -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -X POST "$API/groups" -d "{\"group_id\":\"$g\"}" >/dev/null
  curl -sfk -H "Authorization: Bearer $T" -H 'Content-Type: application/xml' -X PUT "$API/groups/$g/configuration" --data-binary "@$f" >/dev/null
  echo "groupe $g : ok"
done
