#!/bin/bash
# Lancé par l'image agent avant le démarrage : remet la clé d'agent gardée sur le nœud (/var/lib/wazuh-agent),
# pour qu'un pod recréé garde son identité au lieu de se réinscrire. agent-keysync la recopie quand elle change.
# (Pas de lien symbolique : l'agent remplace le fichier au lieu d'écrire dedans.)
set -e
if [ -s /keys/client.keys ]; then
  cp /keys/client.keys /var/ossec/etc/client.keys
  chown wazuh:wazuh /var/ossec/etc/client.keys
  chmod 640 /var/ossec/etc/client.keys
fi
