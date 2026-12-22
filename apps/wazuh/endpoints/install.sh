#!/bin/sh
# Installe les scripts de réponse active de Tower sur un poste Linux ou macOS où l'agent Wazuh est déjà installé.
#   sudo sh install.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "à lancer avec sudo"; exit 1; }
D=$(cd "$(dirname "$0")" && pwd)
case $(uname) in
  Linux)  OSSEC=/var/ossec; SRC=$D/active-response/linux/tower-ar.sh
          command -v nft >/dev/null || { echo "installer d'abord nftables : apt install nftables"; exit 1; } ;;
  Darwin) OSSEC=/Library/Ossec; SRC=$D/active-response/macos/tower-ar.sh ;;
  *) echo "système non géré"; exit 1 ;;
esac
[ -d "$OSSEC/active-response/bin" ] || { echo "agent Wazuh absent ($OSSEC)"; exit 1; }
for a in isolate release kill unblock; do
  cp "$SRC" "$OSSEC/active-response/bin/tower-$a.sh"
  chown root:wazuh "$OSSEC/active-response/bin/tower-$a.sh"
  chmod 750 "$OSSEC/active-response/bin/tower-$a.sh"
done
if [ "$(uname)" = Darwin ]; then
  P=/Library/LaunchDaemons/fr.sachaguerin.tower-expire.plist
  cat > "$P" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>fr.sachaguerin.tower-expire</string>
  <key>ProgramArguments</key><array><string>$OSSEC/active-response/bin/tower-release.sh</string><string>--expire</string></array>
  <key>StartInterval</key><integer>60</integer>
  <key>RunAtLoad</key><true/>
</dict></plist>
PLIST
  chown root:wheel "$P"; chmod 644 "$P"
  launchctl bootout system "$P" 2>/dev/null || true
  launchctl bootstrap system "$P"
fi
echo "scripts Tower installés dans $OSSEC/active-response/bin"
