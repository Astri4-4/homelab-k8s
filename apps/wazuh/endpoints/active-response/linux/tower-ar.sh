#!/bin/sh
# Réponse active manuelle de Tower, Linux. Installé sous quatre noms (install.sh), le nom choisit l'action :
#   tower-isolate.sh  coupe le réseau sauf le manager, le DNS et le transport WireGuard ; expire seul après 8 h
#   tower-release.sh  lève l'isolement
#   tower-kill.sh     tue un processus (PID ou nom exact)
#   tower-unblock.sh  retire une IP bloquée par firewall-drop
# Entrée : une ligne JSON de wazuh-execd ; l'argument éventuel est parameters.extra_args[0].
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
OSSEC=${OSSEC_DIR:-/var/ossec}
DNS=${TOWER_DNS:-192.168.10.1}
TTL=${TOWER_ISOLATE_TTL:-28800}
ME=$(basename "$0" .sh)
log() { echo "$(date '+%Y/%m/%d %H:%M:%S') $ME: $*" >> "$OSSEC/logs/active-responses.log" 2>/dev/null; echo "$ME: $*" >&2; }
die() { log "ERROR $*"; exit 1; }

IFS= read -r INPUT || [ -n "${INPUT:-}" ] || die "no input"
ARG=$(printf '%s' "$INPUT" | sed -n 's/.*"extra_args"[[:space:]]*:[[:space:]]*\[[[:space:]]*"\([^"]*\)".*/\1/p')
CMD=$(printf '%s' "$INPUT" | sed -n 's/.*"command"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p')

release() {
  if nft list table inet tower_isolate >/dev/null 2>&1; then
    nft delete table inet tower_isolate || die "cannot remove the isolation"
  fi
  log "released"
}

manager_ips() {
  for h in $(sed -n 's/.*<address>\([^<]*\)<\/address>.*/\1/p' "$OSSEC/etc/ossec.conf" | sort -u); do
    case $h in *[!0-9.]*) getent ahostsv4 "$h" | awk '{print $1}' ;; *) echo "$h" ;; esac
  done | sort -u
}

isolate() {
  command -v nft >/dev/null || die "nftables is not installed"
  # sans IP de manager connue on n'isole pas : le poste ne pourrait plus recevoir "release"
  MGR=$(manager_ips | paste -sd, -)
  [ -n "$MGR" ] || die "manager address not resolved, not isolating"
  # poste relié par WireGuard : garder le tunnel, sinon le manager devient injoignable (le contenu du tunnel reste filtré)
  WGO=""; WGI=""
  if command -v wg >/dev/null; then
    for e in $(wg show all endpoints 2>/dev/null | awk '{print $3}' | grep -E '^[0-9.]+:[0-9]+$'); do
      WGO="$WGO
    ip daddr ${e%:*} udp dport ${e##*:} accept"
      WGI="$WGI
    ip saddr ${e%:*} udp sport ${e##*:} accept"
    done
  fi
  # L'expiration est portée par le noyau (éléments à durée limitée) : aucun minuteur à perdre si l'agent redémarre.
  nft -f - <<EOF || die "nft refused the rules"
table inet tower_isolate
delete table inet tower_isolate
table inet tower_isolate {
  set live { typeof meta nfproto; flags timeout; elements = { ipv4 timeout ${TTL}s, ipv6 timeout ${TTL}s } }
  chain tower_out {
    type filter hook output priority -10; policy accept;
    meta nfproto != @live accept
    oif "lo" accept
    ip daddr { $MGR } tcp dport { 1514, 1515 } accept
    ip daddr $DNS meta l4proto { tcp, udp } th dport 53 accept
    udp dport 67 accept
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept$WGO
    drop
  }
  chain tower_in {
    type filter hook input priority -10; policy accept;
    meta nfproto != @live accept
    iif "lo" accept
    ip saddr { $MGR } tcp sport { 1514, 1515 } accept
    ip saddr $DNS meta l4proto { tcp, udp } th sport 53 accept
    udp dport 68 accept
    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept$WGI
    drop
  }
  chain tower_fwd {
    type filter hook forward priority -10; policy accept;
    meta nfproto != @live accept
    drop
  }
}
EOF
  log "isolated for ${TTL}s, manager $MGR still reachable"
}

protected() { case $1 in wazuh-*|systemd|systemd-*|init|dbus-daemon) return 0 ;; esac; return 1; }

kill_process() {
  case $ARG in
    ''|*[!A-Za-z0-9_.-]*) die "invalid process" ;;
    *[!0-9]*)
      protected "$ARG" && die "$ARG is protected"
      # comm est tronqué à 15 caractères par le noyau
      n=$(printf '%.15s' "$ARG"); protected "$n" && die "$ARG is protected"
      pkill -KILL -x -- "$n" || die "no process named $ARG"
      log "killed $ARG" ;;
    *)
      [ "${#ARG}" -le 10 ] && [ "$ARG" -gt 4 ] || die "PID $ARG refused"
      [ -r "/proc/$ARG/comm" ] || die "no process $ARG"
      n=$(cat "/proc/$ARG/comm"); protected "$n" && die "$n is protected"
      kill -KILL "$ARG" || die "cannot kill $ARG"
      log "killed $ARG ($n)" ;;
  esac
}

unblock() {
  case $ARG in ''|*[!0-9A-Fa-f.:]*) die "invalid IP" ;; *:*) T=ip6tables ;; *) T=iptables ;; esac
  c=0
  for chain in INPUT FORWARD; do
    while $T -w -D "$chain" -s "$ARG" -j DROP 2>/dev/null; do c=$((c + 1)); done
  done
  log "unblocked $ARG ($c rules removed)"
}

case $ME in
  tower-isolate) if [ "$CMD" = delete ]; then release; else isolate; fi ;;
  tower-release) release ;;
  tower-kill)    [ "$CMD" = delete ] || kill_process ;;
  tower-unblock) [ "$CMD" = delete ] || unblock ;;
  *) die "unknown action" ;;
esac
