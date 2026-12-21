#!/bin/bash
# Lancé par l'image agent avant le démarrage : client.keys vit sur le nœud (/var/lib/wazuh-agent), pas dans le conteneur,
# pour qu'un pod recréé garde son identité au lieu de se réinscrire.
set -e
touch /keys/client.keys
chown root:wazuh /keys/client.keys
chmod 640 /keys/client.keys
ln -sf /keys/client.keys /var/ossec/etc/client.keys
