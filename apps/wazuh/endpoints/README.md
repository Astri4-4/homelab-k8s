# Installer un poste dans le SIEM Wazuh

Manager : `wazuh.home.sachaguerin.fr` (LAN ou VPN WireGuard). Agent **4.14.12**, la version du manager : un agent plus récent est refusé.
Groupes : `windows`, `macos`, `linux`. Mot de passe d'inscription (depuis une machine qui a accès au cluster) :

    # Linux, macOS
    kubectl -n wazuh get secret wazuh-authd-pass -o jsonpath='{.data.authd\.pass}' | base64 -d
    # Windows (PowerShell) : met le mot de passe dans $p, sans l'afficher
    $p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((kubectl -n wazuh get secret wazuh-authd-pass -o jsonpath='{.data.authd\.pass}'))).Trim()

Pour chaque poste : installer l'agent, puis les scripts Tower (sans eux, Isolate / Release / Kill / Unblock ne font rien), puis vérifier
qu'il apparaît « Online » dans Tower › Security.

## Windows 11 (PowerShell administrateur)

    Invoke-WebRequest https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi -OutFile $env:TEMP\wazuh-agent.msi
    if (-not $p) { $p = Read-Host "Mot de passe d'inscription" }
    Start-Process msiexec -Wait -ArgumentList "/i $env:TEMP\wazuh-agent.msi /q WAZUH_MANAGER=wazuh.home.sachaguerin.fr WAZUH_REGISTRATION_PASSWORD=$p WAZUH_AGENT_GROUP=windows"
    powershell -ExecutionPolicy Bypass -File C:\chemin\vers\homelab-k8s\apps\wazuh\endpoints\install.ps1
    Start-Service WazuhSvc

Sysmon (détail des processus et connexions), config de https://github.com/olafhartong/sysmon-modular :

    Sysmon64.exe -accepteula -i sysmonconfig.xml

Le groupe `windows` collecte déjà son canal, celui de PowerShell et celui de Defender.

## Ubuntu

    curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
    sudo apt update
    read -rs P    # mot de passe d'inscription
    sudo WAZUH_MANAGER=wazuh.home.sachaguerin.fr WAZUH_REGISTRATION_PASSWORD="$P" WAZUH_AGENT_GROUP=linux apt install wazuh-agent=4.14.12-1 nftables
    sudo apt-mark hold wazuh-agent
    sudo sh install.sh
    sudo systemctl enable --now wazuh-agent

## macOS

Télécharger `wazuh-agent-4.14.12-1.arm64.pkg` (Apple Silicon) ou `.intel64.pkg` depuis https://packages.wazuh.com/4.x/macos/, puis :

    read -rs P    # mot de passe d'inscription
    printf "WAZUH_MANAGER='wazuh.home.sachaguerin.fr'\nWAZUH_REGISTRATION_PASSWORD='%s'\nWAZUH_AGENT_GROUP='macos'\n" "$P" > /tmp/wazuh_envs
    sudo installer -pkg wazuh-agent-4.14.12-1.*.pkg -target / ; rm -f /tmp/wazuh_envs
    sudo sh install.sh
    sudo /Library/Ossec/bin/wazuh-control start

Réglages › Confidentialité et sécurité › Accès complet au disque : ajouter les binaires de `/Library/Ossec/bin`.

## Ce que font les scripts
- **isolate** : coupe tout sauf le manager (1514, 1515), le DNS de 192.168.10.1 et le transport WireGuard. Expire seul après 8 h.
  Refuse d'isoler si l'adresse du manager ne se résout pas.
- **release** : lève l'isolement. **À la main si Tower est injoignable** — Windows : `Get-NetFirewallRule -Group 'Tower isolation' | Remove-NetFirewallRule` ;
  Linux : `sudo nft delete table inet tower_isolate` ; macOS : `sudo pfctl -a com.apple/tower -F rules`.
- **kill** : PID > 4 ou nom exact ; refuse l'agent et les processus système. **unblock** : retire une IP bloquée par la réponse auto.

Tests : `active-response/linux/test.sh` (conteneur jetable), `tower-ar.ps1 <action> -DryRun` sous Windows. Le script macOS n'a pas encore tourné sur un vrai Mac :
le premier essai d'isolement se fait devant la machine.
