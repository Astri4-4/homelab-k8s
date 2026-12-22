#!/bin/sh
# Réponse active manuelle de Tower, macOS (pf). Même principe que linux/tower-ar.sh : le nom du fichier choisit l'action.
# Les règles vont dans l'ancre com.apple/tower : le pf.conf d'origine charge déjà com.apple/*, rien à y modifier.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin:/opt/homebrew/bin
OSSEC=${OSSEC_DIR:-/Library/Ossec}
DNS=${TOWER_DNS:-192.168.10.1}
TTL=${TOWER_ISOLATE_TTL:-28800}
ANCHOR=com.apple/tower
DEADLINE=/var/db/tower-isolate.deadline
PLIST=/Library/LaunchDaemons/fr.sachaguerin.tower-expire.plist
ME=$(basename "$0" .sh)
log() { echo "$(date '+%Y/%m/%d %H:%M:%S') $ME: $*" >> "$OSSEC/logs/active-responses.log" 2>/dev/null; echo "$ME: $*" >&2; }
die() { log "ERROR $*"; exit 1; }

release() {
  pfctl -a "$ANCHOR" -F rules 2>/dev/null || die "cannot remove the isolation"
  # rend la référence prise par pfctl -E : pf se recoupe s'il n'était pas actif avant
  if [ -s "$DEADLINE.token" ]; then pfctl -X "$(cat "$DEADLINE.token")" 2>/dev/null; fi
  rm -f "$DEADLINE" "$DEADLINE.token"
  log "released"
}

# appelé chaque minute par launchd (install.sh) : lève l'isolement à l'échéance, même après un redémarrage de l'agent
if [ "${1:-}" = --expire ]; then
  [ -s "$DEADLINE" ] || exit 0
  [ "$(date +%s)" -lt "$(cat "$DEADLINE")" ] || release
  exit 0
fi

IFS= read -r INPUT || [ -n "${INPUT:-}" ] || die "no input"
ARG=$(printf '%s' "$INPUT" | sed -n 's/.*"extra_args"[[:space:]]*:[[:space:]]*\[[[:space:]]*"\([^"]*\)".*/\1/p')
CMD=$(printf '%s' "$INPUT" | sed -n 's/.*"command"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p')

manager_ips() {
  for h in $(sed -n 's/.*<address>\([^<]*\)<\/address>.*/\1/p' "$OSSEC/etc/ossec.conf" | sort -u); do
    case $h in *[!0-9.]*) dscacheutil -q host -a name "$h" | awk '/^ip_address:/ {print $2}' ;; *) echo "$h" ;; esac
  done | sort -u
}

isolate() {
  [ -f "$PLIST" ] || die "expiry job missing (run install.sh), not isolating"
  MGR=$(manager_ips | paste -sd, -)
  [ -n "$MGR" ] || die "manager address not resolved, not isolating"
  WG=""
  if command -v wg >/dev/null; then
    for e in $(wg show all endpoints 2>/dev/null | awk '{print $3}' | grep -E '^[0-9.]+:[0-9]+$'); do
      WG="$WG
pass out quick inet proto udp to ${e%:*} port ${e##*:}"
    done
  fi
  echo $(( $(date +%s) + TTL )) > "$DEADLINE"
  if ! pfctl -a "$ANCHOR" -f - 2>/dev/null <<EOF
pass quick on lo0 all
pass out quick inet proto tcp to { $MGR } port { 1514, 1515 }
pass out quick inet proto { tcp, udp } to $DNS port 53
pass quick inet proto udp from any port { 67, 68 } to any port { 67, 68 }$WG
block drop quick all
EOF
  then rm -f "$DEADLINE"; die "pf refused the rules"; fi
  # une seule référence pf, même si l'isolement est relancé
  [ -s "$DEADLINE.token" ] || pfctl -E 2>&1 | sed -n 's/^Token : //p' > "$DEADLINE.token"
  # sans cela les connexions déjà ouvertes survivraient ; l'agent se reconnecte seul
  pfctl -F states 2>/dev/null
  log "isolated for ${TTL}s, manager $MGR still reachable"
}

protected() { case $1 in wazuh-*|launchd|kernel_task|WindowServer|loginwindow) return 0 ;; esac; return 1; }

kill_process() {
  case $ARG in
    ''|*[!A-Za-z0-9_.-]*) die "invalid process" ;;
    *[!0-9]*)
      protected "$ARG" && die "$ARG is protected"
      killall -KILL -- "$ARG" 2>/dev/null || die "no process named $ARG"
      log "killed $ARG" ;;
    *)
      [ "${#ARG}" -le 10 ] && [ "$ARG" -gt 4 ] || die "PID $ARG refused"
      n=$(ps -p "$ARG" -o comm=) || die "no process $ARG"
      n=$(basename "$n"); protected "$n" && die "$n is protected"
      kill -KILL "$ARG" || die "cannot kill $ARG"
      log "killed $ARG ($n)" ;;
  esac
}

unblock() {
  case $ARG in ''|*[!0-9A-Fa-f.:]*) die "invalid IP" ;; esac
  pfctl -t wazuh_fwtable -T delete "$ARG" 2>/dev/null || log "$ARG was not in wazuh_fwtable"
  log "unblocked $ARG"
}

case $ME in
  tower-isolate) if [ "$CMD" = delete ]; then release; else isolate; fi ;;
  tower-release) release ;;
  tower-kill)    [ "$CMD" = delete ] || kill_process ;;
  tower-unblock) [ "$CMD" = delete ] || unblock ;;
  *) die "unknown action" ;;
esac
