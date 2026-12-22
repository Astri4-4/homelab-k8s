"""Relais syslog : TrueNAS écrit en RFC 5424, que Wazuh 4 ne décode pas (aucune règle sshd, sudo... ne se déclenche).
Convertit chaque message en RFC 3164 et l'écrit dans un fichier que lit l'agent Wazuh du même pod (agent-truenas.yaml)."""
import os
import re
import socket

MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
RFC5424 = re.compile(
    r'<\d+>1 \d{4}-(\d\d)-(\d\d)T(\d\d:\d\d:\d\d)\S* (\S+) (\S+) (\S+) \S+ '
    r'(?:-|(?:\[(?:[^\]"\\]|\\.|"(?:[^"\\]|\\.)*")*\])+)(?: (.*))?$', re.S)


def convert(raw):
    text = raw.decode("utf-8", "replace").rstrip("\r\n\0")
    m = RFC5424.match(text)
    if not m:
        return re.sub(r"^<\d+>", "", text).replace("\n", " ")
    month, day, clock, host, app, pid, msg = m.groups()
    tag = app if pid == "-" else f"{app}[{pid}]"
    msg = (msg or "").removeprefix("\ufeff")
    return f"{MONTHS[int(month) - 1]} {int(day):2d} {clock} {host} {tag}: {msg}".replace("\n", " ")


def main(path="/logs/truenas.log", limit=20_000_000):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("0.0.0.0", 5140))
    out = open(path, "a", encoding="utf-8")
    print("relais syslog : 5140 ->", path, flush=True)
    while True:
        raw, _ = server.recvfrom(65535)
        out.write(convert(raw) + "\n")
        out.flush()
        if out.tell() > limit:   # un seul ancien fichier gardé ; l'agent suit le nouveau
            out.close()
            os.replace(path, path + ".1")
            out = open(path, "a", encoding="utf-8")


if __name__ == "__main__":
    main()
