"""Mirror an H.265 file to the receiver the way an iPad does, to measure picture quality and speed.

    python mirror_sender.py --host TV --package PKG --video clip.h265 --width 3840 --height 2160

The file must be raw Annex B H.265 without B-frames. The PIN is read from the TV over adb.
"""

import argparse
import ctypes
import hashlib
import os
import pathlib
import plistlib
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from airplay_client import BPLIST, Client
from run import App

LIB = pathlib.Path(__file__).resolve().parents[2] / "app/src/main/cpp/third_party/UxPlay/lib/playfair"
VPS, SPS, PPS = 32, 33, 34
NTP_EPOCH = 2208988800


def ntp(t):
    return (int(t + NTP_EPOCH) << 32) | int((t % 1) * (1 << 32))


def playfair(keymsg, ekey):
    """The key the receiver will derive from ekey, computed with the receiver's own library."""
    with tempfile.TemporaryDirectory() as d:
        so = f"{d}/playfair.so"
        subprocess.run(["cc", "-w", "-O1", "-shared", "-fPIC", "-o", so, *map(str, LIB.glob("*.c"))], check=True)
        out = ctypes.create_string_buffer(16)
        ctypes.CDLL(so).playfair_decrypt(ctypes.create_string_buffer(keymsg, 164),
                                         ctypes.create_string_buffer(ekey, 72), out)
        return out.raw


def answer_timing(sock):
    while True:
        try:
            data, peer = sock.recvfrom(128)
        except OSError:
            return
        now = struct.pack(">Q", ntp(time.time()))
        sock.sendto(b"\x80\xd3\x00\x07\0\0\0\0" + data[24:32] + now + now, peer)


def frames(path):
    """Split into access units; return (parameter sets, [length-prefixed frame, ...])."""
    nals = [n.rstrip(b"\0") if i else n for i, n in enumerate(re.split(b"\0\0\0?\1", path.read_bytes())[1:], 1)]
    params, out, cur = {}, [], b""
    for n in nals:
        kind = (n[0] >> 1) & 0x3F
        if kind in (VPS, SPS, PPS):
            params.setdefault(kind, n)
            continue
        if kind >= 32 and kind != 39:
            continue
        if kind < 32 and n[2] & 0x80 and has_picture(cur):
            out.append(cur)
            cur = b""
        cur += struct.pack(">I", len(n)) + n
    return params, out + [cur]


def has_picture(unit):
    i = 0
    while i < len(unit):
        size = struct.unpack_from(">I", unit, i)[0]
        if (unit[i + 4] >> 1) & 0x3F < 32:
            return True
        i += 4 + size
    return False


def header(size, kind, option, stamp, w=0, h=0):
    p = bytearray(128)
    struct.pack_into("<I", p, 0, size)
    p[4:8] = bytes([kind, 0, *option])
    struct.pack_into("<Q", p, 8, stamp)
    if w:
        for at in (16, 40, 56):
            struct.pack_into("<ff", p, at, w, h)
    return bytes(p)


class Mirror:
    def __init__(self, host, package):
        self.host = host
        self.c = Client(host, 7000)
        c = self.c
        c.pin_start()
        pin = App(package).pin_on_screen()
        assert pin, "no PIN on screen"
        assert c.pair(pin) == 200, "pairing failed"
        code, body = c.rtsp("POST", "/pair-verify", c.auth.verify1(), "application/octet-stream")
        assert code == 200, f"pair-verify answered {code}"
        self.secret = c.auth._verify_private.exchange(X25519PublicKey.from_public_bytes(body[:32]))
        assert c.rtsp("POST", "/pair-verify", c.auth.verify2(body[:32], body[32:]),
                      "application/octet-stream")[0] == 200

    def start(self, stream_id=12345):
        c = self.c
        octets = "application/octet-stream"
        assert c.rtsp("POST", "/fp-setup", b"FPLY\x03\x01\x01\0\0\0\0\x04\x02\0\0\xbb", octets)[0] == 200
        keymsg = b"FPLY\x03\x01\x03\0\0\0\0\x98\0" + bytes(151)
        assert c.rtsp("POST", "/fp-setup", keymsg, octets)[0] == 200
        ekey = os.urandom(72)
        audio_key = hashlib.sha512(playfair(keymsg, ekey) + self.secret).digest()[:16]

        timing = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        timing.bind(("0.0.0.0", 0))
        threading.Thread(target=answer_timing, args=(timing,), daemon=True).start()
        url = f"rtsp://{self.host}/1"

        def setup(values):
            code, body = c.rtsp("SETUP", url, plistlib.dumps(values, fmt=plistlib.FMT_BINARY), BPLIST)
            assert code == 200, f"SETUP answered {code}"
            return plistlib.loads(body)
        setup({"deviceID": "02:00:00:00:00:01", "name": "Test sender", "model": "iPad0,0", "ekey": ekey,
               "eiv": os.urandom(16), "et": 32, "timingProtocol": "NTP", "timingPort": timing.getsockname()[1]})
        port = setup({"streams": [{"type": 110, "streamConnectionID": stream_id}]})["streams"][0]["dataPort"]
        c.rtsp("RECORD", url)

        key = hashlib.sha512(b"AirPlayStreamKey%d" % stream_id + audio_key).digest()[:16]
        iv = hashlib.sha512(b"AirPlayStreamIV%d" % stream_id + audio_key).digest()[:16]
        self.crypt = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
        self.data = socket.create_connection((self.host, port), 5)
        self.data.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def send(self, params, units, w, h, fps, seconds):
        config = b"\0\0\0\0hvc1".ljust(0x75, b"\0")
        for mark, kind in ((0xA0, VPS), (0xA1, SPS), (0xA2, PPS)):
            config += bytes([mark, 0, 1]) + struct.pack(">H", len(params[kind])) + params[kind]
        begin, late, beat = time.time(), 0, 0
        for i in range(int(seconds * fps)):
            due = begin + i / fps
            pause = due - time.time()
            if pause > 0:
                time.sleep(pause)
            late += pause < -0.05
            stamp = ntp(due)
            if i == 0:
                self.data.sendall(header(len(config), 1, (0x1E, 1), stamp, w, h) + config)
            unit = units[i % len(units)]
            self.data.sendall(header(len(unit), 0, (0, 0), stamp) + self.crypt.update(unit))
            if due - beat > 2:
                beat = due
                self.c.rtsp("POST", "/feedback")
        return late

    def close(self):
        self.data.close()
        self.c.close()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", required=True)
    p.add_argument("--package", required=True)
    p.add_argument("--video", required=True, type=pathlib.Path)
    p.add_argument("--width", type=int, required=True)
    p.add_argument("--height", type=int, required=True)
    p.add_argument("--fps", type=float, default=60)
    p.add_argument("--seconds", type=float, default=20)
    a = p.parse_args()
    params, units = frames(a.video)
    print(f"{len(units)} frames in the file", flush=True)
    m = Mirror(a.host, a.package)
    m.start()
    print("mirroring", flush=True)
    late = m.send(params, units, a.width, a.height, a.fps, a.seconds)
    print(f"sent {int(a.seconds * a.fps)} frames, {late} late")
    m.close()


if __name__ == "__main__":
    main()
