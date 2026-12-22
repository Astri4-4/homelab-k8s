#!/bin/bash
# Test de tower-ar.sh, à lancer en root dans un conteneur JETABLE avec NET_ADMIN (paquets : nftables iptables curl procps).
# Coupe le réseau du conteneur : ne jamais lancer sur une vraie machine.
set -eu
[ -f /.dockerenv ] || [ -n "${KUBERNETES_SERVICE_HOST:-}" ] || { echo "conteneur uniquement"; exit 1; }
D=$(cd "$(dirname "$0")" && pwd); W=$(mktemp -d); mkdir -p "$W/bin" "$W/etc" "$W/logs"
export OSSEC_DIR=$W
for a in isolate release kill unblock; do cp "$D/tower-ar.sh" "$W/bin/tower-$a.sh"; chmod +x "$W/bin/tower-$a.sh"; done
MGR=${TEST_MANAGER:?adresse d un manager joignable}; export TOWER_DNS=${TEST_DNS:-192.168.10.1}
OUT=${TEST_OUTSIDE:-1.1.1.1}
echo "<address>$MGR</address>" > "$W/etc/ossec.conf"
ar() { printf '{"version":1,"command":"%s","parameters":{"extra_args":[%s],"alert":{}}}\n' "$2" "${3:+\"$3\"}" | "$W/bin/tower-$1.sh"; }
tcp() { timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }
ok() { "$@" || { echo "ECHEC : $*"; exit 1; }; }
ko() { if "$@" 2>/dev/null; then echo "ECHEC (aurait dû échouer) : $*"; exit 1; fi; }

ok tcp "$OUT" 443; ok tcp "$MGR" 1514
ar isolate add
ko tcp "$OUT" 443; ok tcp "$MGR" 1514; ko tcp "$MGR" 55000
if [ -n "${TEST_DNS:-}" ]; then ok tcp "$TEST_DNS" 53; fi
ar isolate add                                   # deux fois de suite : pas d'erreur
ar isolate delete; ok tcp "$OUT" 443             # commande delete
ar isolate add; ko tcp "$OUT" 443
ar release add; ok tcp "$OUT" 443; ko nft list table inet tower_isolate
ar release add                                   # déjà levé : pas d'erreur
TOWER_ISOLATE_TTL=4 ar isolate add; ko tcp "$OUT" 443; sleep 3; ok tcp "$OUT" 443   # expiration seule
ar release add
echo "<address>nom.invalide.test</address>" > "$W/etc/ossec.conf"
ko ar isolate add; ok tcp "$OUT" 443             # manager inconnu : pas d'isolement
echo "isolement OK"

sleep 300 & P=$!
for bad in 1 4 0 "a;b" "../x" "" wazuh-agentd systemd 99999999999; do ko ar kill add "$bad"; done
ok kill -0 "$P"; ar kill add "$P"; wait "$P" 2>/dev/null || true; ko kill -0 "$P"
cp "$(command -v sleep)" "$W/wazuh-fake"; "$W/wazuh-fake" 300 & P=$!; sleep 0.3
ko ar kill add "$P"; ok kill -0 "$P"; kill "$P"
cp "$(command -v sleep)" "$W/evilproc"; "$W/evilproc" 300 & P=$!; sleep 0.3
ar kill add evilproc; wait "$P" 2>/dev/null || true; ko kill -0 "$P"
echo "kill OK"

for c in INPUT FORWARD; do iptables -I $c -s 203.0.113.9 -j DROP; iptables -I $c -s 203.0.113.10 -j DROP; done
ar unblock add 203.0.113.9
ko iptables -C INPUT -s 203.0.113.9 -j DROP; ok iptables -C INPUT -s 203.0.113.10 -j DROP
ko ar unblock add '1.2.3.4; reboot'
echo "unblock OK"
echo OK
