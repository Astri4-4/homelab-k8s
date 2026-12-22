"""python3 apps/wazuh/conf/test_syslog_relay.py"""
import importlib.util
import pathlib

spec = importlib.util.spec_from_file_location("relay", pathlib.Path(__file__).with_name("syslog-relay.py"))
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)
for src, want in [
    ("<38>1 2026-12-22T12:20:17+01:00 Truenas sshd 1699453 - - Failed password for bob from 203.0.113.9 port 1 ssh2",
     "Dec 22 12:20:17 Truenas sshd[1699453]: Failed password for bob from 203.0.113.9 port 1 ssh2"),
    ("<30>1 2026-01-02T03:04:05.123Z nas systemd - - - \ufeffStarted x\n", "Jan  2 03:04:05 nas systemd: Started x"),
    ('<13>1 2026-01-02T03:04:05Z nas app 1 ID [a b="x\\"] y"][c d="e"] hello [z]', "Jan  2 03:04:05 nas app[1]: hello [z]"),
    ("<13>1 2026-01-02T03:04:05Z nas app 1 - -", "Jan  2 03:04:05 nas app[1]: "),
    ("<38>Dec 22 12:20:17 nas sshd[1]: deja au bon format", "Dec 22 12:20:17 nas sshd[1]: deja au bon format"),
    ("<13>1 2026-01-02T03:04:05Z nas app 1 - - a\nb", "Jan  2 03:04:05 nas app[1]: a b"),
    ("n'importe quoi", "n'importe quoi"),
]:
    got = relay.convert(src.encode())
    assert got == want, f"\n{got!r}\n{want!r}"
print("syslog-relay OK")
