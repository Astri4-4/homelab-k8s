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

# Rétention des index chauds : 7 jours (wazuh-alerts-*, wazuh-archives-*). Les snapshots 90 j sont sur le NAS (dépôt nas).
idx() { curl -sk -u "$IDX_USER:$IDX_PASS" -H 'Content-Type: application/json' "$@"; }
if [ "$(idx -o /dev/null -w '%{http_code}' "$IDX/_plugins/_ism/policies/wazuh-7d")" = 404 ]; then
  idx -sf -X PUT "$IDX/_plugins/_ism/policies/wazuh-7d" -d '{"policy":{
    "description":"Wazuh : index supprimés après 7 jours",
    "default_state":"hot",
    "states":[
      {"name":"hot","actions":[],"transitions":[{"state_name":"delete","conditions":{"min_index_age":"7d"}}]},
      {"name":"delete","actions":[{"delete":{}}],"transitions":[]}],
    "ism_template":[{"index_patterns":["wazuh-alerts-*","wazuh-archives-*"],"priority":100}]}}' >/dev/null
  echo "politique ISM wazuh-7d : créée"
fi
# index créés avant la politique (ism_template ne vaut que pour les nouveaux) ; déjà gérés = ignorés
idx -X POST "$IDX/_plugins/_ism/add/wazuh-alerts-*,wazuh-archives-*" -d '{"policy_id":"wazuh-7d"}' >/dev/null
echo "ISM : ok"
