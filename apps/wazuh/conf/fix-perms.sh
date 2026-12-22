#!/bin/sh
# Lancé par l'image du manager après la copie de /wazuh-config-mount. fsGroup rend les fichiers du volume modifiables
# par le groupe, et Wazuh refuse alors d'exécuter une intégration (« has write permissions ») : aucune alerte ne partait.
chown root:wazuh /var/ossec/integrations/* && chmod 750 /var/ossec/integrations/*
