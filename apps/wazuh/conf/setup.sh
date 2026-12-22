#!/bin/sh
# Config Wazuh qui vit dans l'API (groupes, agent.conf, compte de Tower) ou dans l'indexer (ISM, compte de Tower) :
# réappliquée toutes les heures depuis git.
# Idempotent : un groupe ou une politique déjà là n'est pas une erreur.
set -eu
API=https://wazuh-manager:55000
IDX=https://indexer:9200
AM=http://monitoring-kube-prometheus-alertmanager.monitoring.svc:9093/api/v2/alerts
T=$(curl -sfk -u "$API_USER:$API_PASS" -X POST "$API/security/user/authenticate?raw=true")
api() { curl -sfk -H "Authorization: Bearer $T" -H 'Content-Type: application/json' "$@"; }
for f in /groups/*.conf; do
  g=$(basename "$f" .conf)
  curl -sk -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -X POST "$API/groups" -d "{\"group_id\":\"$g\"}" >/dev/null
  curl -sfk -H "Authorization: Bearer $T" -H 'Content-Type: application/xml' -X PUT "$API/groups/$g/configuration" --data-binary "@$f" >/dev/null
  echo "groupe $g : ok"
done

# Rétention des index chauds : 7 jours (wazuh-alerts-*, wazuh-archives-*). Les snapshots 90 j sont sur le NAS (dépôt nas).
idx() { curl -sk -u "$IDX_USER:$IDX_PASS" -H 'Content-Type: application/json' "$@"; }
# un mot de passe refusé doit faire échouer le Job (401 n'est pas 404 : il passait inaperçu)
idx -f "$IDX/_plugins/_security/authinfo" >/dev/null || { echo "indexer : connexion refusée"; exit 1; }
if [ "$(idx -o /dev/null -w '%{http_code}' "$IDX/_plugins/_ism/policies/wazuh-7d")" = 404 ]; then
  idx -f -X PUT "$IDX/_plugins/_ism/policies/wazuh-7d" -d '{"policy":{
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

# Snapshots : chaque nuit à 2 h vers le NAS, gardés 90 jours. Un premier est pris tout de suite.
alert() { curl -sf -H 'Content-Type: application/json' "$AM" -d "[{\"labels\":{\"alertname\":\"$1\",\"severity\":\"warning\",\"namespace\":\"wazuh\"},\"annotations\":{\"summary\":\"$2\"},\"endsAt\":\"$(date -u -d "@$(($(date +%s) + 7200))" +%Y-%m-%dT%H:%M:%SZ)\"}]"; }
if ! idx -f -X PUT "$IDX/_snapshot/nas" -d '{"type":"fs","settings":{"location":"/mnt/archive/snapshots","compress":true}}' >/dev/null; then
  echo "dépôt nas : inaccessible"; alert WazuhSnapshotFailed "Wazuh snapshot repository on the NAS is not writable"
else
  if [ "$(idx -o /dev/null -w '%{http_code}' "$IDX/_plugins/_sm/policies/nightly")" = 404 ]; then
    idx -f -X POST "$IDX/_plugins/_sm/policies/nightly" -d '{"description":"Wazuh vers le NAS, 90 jours",
      "creation":{"schedule":{"cron":{"expression":"0 2 * * *","timezone":"Europe/Paris"}},"time_limit":"1h"},
      "deletion":{"schedule":{"cron":{"expression":"0 4 * * *","timezone":"Europe/Paris"}},"condition":{"max_age":"90d","min_count":7},"time_limit":"1h"},
      "snapshot_config":{"repository":"nas","indices":"wazuh-alerts-*,wazuh-archives-*","ignore_unavailable":true,"include_global_state":false}}' >/dev/null
    idx -f -X PUT "$IDX/_snapshot/nas/initial-$(date +%s)" -d '{"indices":"wazuh-alerts-*,wazuh-archives-*","ignore_unavailable":true,"include_global_state":false}' >/dev/null
    echo "snapshots : politique créée"
  fi
  # dernier snapshot réussi depuis plus de 26 h
  ok=$(idx -f "$IDX/_cat/snapshots/nas?h=status,end_epoch" | awk '$1=="SUCCESS" && $2>m {m=$2} END {print m+0}')
  run=$(idx -f "$IDX/_cat/snapshots/nas?h=status" | grep -c IN_PROGRESS || true)
  if [ "$run" = 0 ] && [ $(($(date +%s) - ok)) -gt 93600 ]; then echo "snapshots : en retard"; alert WazuhSnapshotFailed "No successful Wazuh snapshot for over 26 h"; else echo "snapshots : ok"; fi
fi

# Comptes de Tower (secret tower-wazuh) : lire les agents, envoyer une réponse active, lire les alertes. Rien d'autre.
# Refaits seulement si la connexion échoue : changer un mot de passe révoque les jetons en cours.
login() { curl -sfk -u "$TOWER_API_USER:$TOWER_API_PASS" -X POST "$API/security/user/authenticate?raw=true" >/dev/null; }
# id d'un objet d'après son nom exact : id_of <liste> <champ> <nom>
id_of() { api "$API/security/$1?limit=500" | tr -d '\n' | sed 's/{"id": /\n&/g' | grep -F "\"$2\": \"$3\"" | sed -n 's/^{"id": \([0-9]*\).*/\1/p' | head -n 1; }
if ! login; then
  P=$(id_of policies name tower-response)
  [ -n "$P" ] || { api -X POST "$API/security/policies" -d '{"name":"tower-response","policy":{"actions":["agent:read","active-response:command"],"resources":["agent:id:*"],"effect":"allow"}}' >/dev/null; P=$(id_of policies name tower-response); }
  R=$(id_of roles name tower)
  [ -n "$R" ] || { api -X POST "$API/security/roles" -d '{"name":"tower"}' >/dev/null; R=$(id_of roles name tower); }
  U=$(id_of users username "$TOWER_API_USER")
  if [ -n "$U" ]; then api -X PUT "$API/security/users/$U" -d "{\"password\":\"$TOWER_API_PASS\"}" >/dev/null
  else api -X POST "$API/security/users" -d "{\"username\":\"$TOWER_API_USER\",\"password\":\"$TOWER_API_PASS\"}" >/dev/null; U=$(id_of users username "$TOWER_API_USER"); fi
  api -X POST "$API/security/roles/$R/policies?policy_ids=$P" >/dev/null
  api -X POST "$API/security/users/$U/roles?role_ids=$R" >/dev/null
  login || { echo "compte API de Tower : échec"; exit 1; }
  echo "compte API de Tower : créé"
fi
if ! curl -sfk -u "$TOWER_IDX_USER:$TOWER_IDX_PASS" "$IDX/_plugins/_security/authinfo" >/dev/null; then
  idx -f -X PUT "$IDX/_plugins/_security/api/roles/tower_alerts" -d '{"index_permissions":[{"index_patterns":["wazuh-alerts-*"],"allowed_actions":["read"]}]}' >/dev/null
  idx -f -X PUT "$IDX/_plugins/_security/api/internalusers/$TOWER_IDX_USER" -d "{\"password\":\"$TOWER_IDX_PASS\"}" >/dev/null
  idx -f -X PUT "$IDX/_plugins/_security/api/rolesmapping/tower_alerts" -d "{\"users\":[\"$TOWER_IDX_USER\"]}" >/dev/null
  echo "compte indexer de Tower : créé"
fi
echo "comptes de Tower : ok"

# Panne du 21/12/2026 : le manager, redémarré disque plein, avait perdu le mot de passe de l'indexer. Les alertes
# passaient (Filebeat) mais plus l'inventaire ni les vulnérabilités, et rien ne l'a signalé pendant 11 h.
since=$(date -u -d "@$(($(date +%s) - 3600))" +%Y-%m-%dT%H:%M:%SZ)
last=$(api "$API/manager/logs?tag=indexer-connector&level=warning&search=No%20available%20server&limit=1&sort=-timestamp" | tr -d '\n' | sed -n 's/.*"timestamp": "\([^"]*\)".*/\1/p')
if [ -n "$last" ] && [ "$(printf '%s\n%s\n' "$since" "$last" | sort | tail -n 1)" = "$last" ]; then
  echo "inventaire non indexé, dernier échec $last : alerte envoyée"
  curl -sf -H 'Content-Type: application/json' "$AM" -d "[{\"labels\":{\"alertname\":\"WazuhIndexerSyncFailed\",\"severity\":\"warning\",\"namespace\":\"wazuh\"},\"annotations\":{\"summary\":\"Wazuh manager cannot write inventory and vulnerabilities to the indexer\",\"description\":\"Last failure $last. Check: kubectl -n wazuh logs wazuh-manager-master-0 | grep indexer-connector. Restarting the pod rewrites its indexer password.\"},\"endsAt\":\"$(date -u -d "@$(($(date +%s) + 7200))" +%Y-%m-%dT%H:%M:%SZ)\"}]"
fi
