"""Relais syslog : TrueNAS écrit en RFC 5424, que Wazuh 4 ne décode pas (aucune règle sshd, sudo... ne se déclenche).
Convertit chaque message en RFC 3164 et le passe au manager (même pod, 127.0.0.1:514). Le reste passe tel quel."""
import re
import socket
import time

MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
RFC5424 = re.compile(
    r'(<\d+>)1 \d{4}-(\d\d)-(\d\d)T(\d\d:\d\d:\d\d)\S* (\S+) (\S+) (\S+) \S+ '
    r'(?:-|(?:\[(?:[^\]"\\]|\\.|"(?:[^"\\]|\\.)*")*\])+)(?: (.*))?$', re.S)


def convert(raw):
    text = raw.decode("utf-8", "replace").rstrip("\r\n\0")
    m = RFC5424.match(text)
    if not m:
        return raw
    pri, month, day, clock, host, app, pid, msg = m.groups()
    tag = app if pid == "-" else f"{app}[{pid}]"
    msg = (msg or "").removeprefix("\ufeff")
    return f"{pri}{MONTHS[int(month) - 1]} {int(day):2d} {clock} {host} {tag}: {msg}".encode()


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("0.0.0.0", 5140))
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print("relais syslog : 5140 -> 127.0.0.1:514", flush=True)
    while True:
        raw, _ = server.recvfrom(65535)
        try:
            out.sendto(convert(raw), ("127.0.0.1", 514))
        except Exception as e:   # un message illisible ou le manager pas encore prêt ne doivent pas arrêter le relais
            print("message perdu :", type(e).__name__, e, flush=True)
            time.sleep(0.1)


if __name__ == "__main__":
    main()
