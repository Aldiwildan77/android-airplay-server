"""List every address the app has a socket to, by reading the kernel's socket tables over adb.

    python netwatch.py --package io.github.jqssun.airplay.secure --seconds 30
"""

import argparse
import ipaddress
import re
import subprocess
import time


def sh(cmd, timeout=90):
    return subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout).stdout


def address(text):
    host, port = text.split(":")
    raw = b"".join(bytes.fromhex(host[i:i + 8])[::-1] for i in range(0, len(host), 8))
    ip = ipaddress.ip_address(raw)
    return getattr(ip, "ipv4_mapped", None) or ip, int(port, 16)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--package", required=True)
    p.add_argument("--seconds", type=int, default=30)
    a = p.parse_args()

    uid = re.search(r"uid:(\d+)", sh(f"pm list packages -U {a.package}"))[1]
    print(f"{a.package} uid={uid}, watching {a.seconds}s")
    seen = {}
    end = time.time() + a.seconds
    samples = 0
    while time.time() < end:
        out = sh("for i in 1 2 3 4 5 6 7 8 9 10; do for f in tcp tcp6 udp udp6; do "
                 f"echo \"#$f\"; grep ' {uid} ' /proc/net/$f; done; sleep 0.1; done")
        proto = ""
        samples += 10
        for line in out.splitlines():
            if line.startswith("#"):
                proto = line[1:4]
                continue
            f = line.split()
            if len(f) < 8 or f[7] != uid:
                continue
            (lip, lport), (rip, rport) = address(f[1]), address(f[2])
            if rport == 0:
                key = (proto, "listening", f"port {lport}" if lport < 32768 else "temporary port")
            else:
                kind = "THIS DEVICE" if rip.is_loopback else "LOCAL NETWORK" if rip.is_private else "INTERNET"
                key = (proto, kind, f"{rip}:{rport}" if rport < 32768 else f"{rip} (client)")
            seen[key] = seen.get(key, 0) + 1
    print(f"{samples} samples")
    for (proto, kind, where), n in sorted(seen.items(), key=lambda x: (x[0][1], x[0][2])):
        print(f"  {kind:<14} {proto} {where}")
    outside = [k for k in seen if k[1] == "INTERNET"]
    print("RESULT: " + ("INTERNET CONNECTIONS FOUND" if outside else "no internet connections"))
    return bool(outside)


if __name__ == "__main__":
    raise SystemExit(main())
