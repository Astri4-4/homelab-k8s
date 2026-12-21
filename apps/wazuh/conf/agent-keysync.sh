#!/bin/sh
# Service s6 : recopie client.keys sur le nœud après une inscription (ou un changement de clé).
while sleep 20; do
  k=/var/ossec/etc/client.keys
  [ -s "$k" ] && ! cmp -s "$k" /keys/client.keys && cp "$k" /keys/client.keys.tmp && mv /keys/client.keys.tmp /keys/client.keys
done
