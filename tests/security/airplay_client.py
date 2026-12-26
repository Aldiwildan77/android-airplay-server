"""Small AirPlay client for testing the receiver: a normal device and an attacker in one.

The PIN pairing maths come from pyatv, so they are independent of the code under test.
"""

import binascii
import hashlib
import os
import plistlib
import socket

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pyatv.auth.hap_pairing import HapCredentials
from pyatv.protocols.airplay.srp import LegacySRPAuthHandler, aes_encrypt, hash_sha512
from cryptography.hazmat.primitives.ciphers import modes

BPLIST = "application/x-apple-binary-plist"


class Closed(Exception):
    """The receiver closed the connection or did not answer."""


class Client:
    def __init__(self, host, port, timeout=6):
        self.sock = socket.create_connection((host, port), timeout)
        self.sock.settimeout(timeout)
        self.buf = b""
        self.cseq = 0
        while True:
            self.auth = LegacySRPAuthHandler(HapCredentials(b"", os.urandom(32), b"", os.urandom(8)))
            self.device_id = binascii.hexlify(self.auth.credentials.client_id).decode().upper()
            if hashlib.sha1(self.device_id.encode()).digest()[0]:
                break  # srptools drops a leading zero byte of this hash, which breaks its proof
        self.auth.initialize()

    def close(self):
        self.sock.close()

    def _line(self):
        while b"\r\n" not in self.buf:
            self._fill()
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line.decode(errors="replace")

    def _fill(self):
        try:
            data = self.sock.recv(65536)
        except (ConnectionError, socket.timeout) as e:
            raise Closed(repr(e)) from e
        if not data:
            raise Closed("connection closed")
        self.buf += data

    def read_message(self):
        """Return (first line, headers, body)."""
        first = self._line()
        headers = {}
        while line := self._line():
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
        length = int(headers.get("content-length", 0))
        while len(self.buf) < length:
            self._fill()
        body, self.buf = self.buf[:length], self.buf[length:]
        return first, headers, body

    def send(self, method, url, protocol, headers=None, body=b""):
        lines = [f"{method} {url} {protocol}"]
        lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
        lines.append(f"Content-Length: {len(body)}")
        try:
            self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
        except OSError as e:
            raise Closed(repr(e)) from e

    def request(self, *args, **kwargs):
        """Return (status code, body)."""
        self.send(*args, **kwargs)
        first, _, body = self.read_message()
        return int(first.split()[1]), body

    def rtsp(self, method, url, body=b"", ctype=None, **extra):
        self.cseq += 1
        headers = {"CSeq": self.cseq, "User-Agent": "AirPlay/320.20", **extra}
        if ctype:
            headers["Content-Type"] = ctype
        return self.request(method, url, "RTSP/1.0", headers, body)

    def http(self, method, url, body=b"", ctype=None, session="test-session"):
        headers = {"X-Apple-Session-ID": session}
        if ctype:
            headers["Content-Type"] = ctype
        return self.request(method, url, "HTTP/1.1", headers, body)

    # --- pairing -----------------------------------------------------------

    def _pin_step(self, **values):
        body = plistlib.dumps(values, fmt=plistlib.FMT_BINARY)
        return self.rtsp("POST", "/pair-setup-pin", body, BPLIST)

    def pin_start(self):
        return self.rtsp("POST", "/pair-pin-start")[0]

    def pin_step1(self, pin="0000"):
        self.auth.step1(self.device_id, pin)
        code, body = self._pin_step(method="pin", user=self.device_id)
        self.server = plistlib.loads(body) if code == 200 else None
        return code

    def pin_step2(self):
        key, proof = self.auth.step2(self.server["pk"], self.server["salt"])
        return self._pin_step(pk=binascii.unhexlify(key), proof=binascii.unhexlify(proof))[0]

    def pin_step2_zero_key(self):
        """A = 0, which SRP-6a servers must refuse."""
        return self._pin_step(pk=b"\0" * 256, proof=b"\0" * 20)[0]

    def _seal_public_key(self, session_key):
        """pyatv's own step 3 fails when the last IV byte is 255, so this one wraps it."""
        aes_key = hash_sha512("Pair-Setup-AES-Key", session_key)[:16]
        iv = bytearray(hash_sha512("Pair-Setup-AES-IV", session_key)[:16])
        iv[-1] = (iv[-1] + 1) & 0xFF
        epk, tag = aes_encrypt(modes.GCM, aes_key, bytes(iv), self.auth._auth_public)
        return self._pin_step(epk=epk, authTag=tag)[0]

    def pin_step3(self):
        return self._seal_public_key(binascii.unhexlify(self.auth.session.key))

    def pin_step3_without_pin(self):
        """Step 3 made with an all-zero session key, as if step 2 had passed."""
        return self._seal_public_key(b"\0" * 40)

    def pair(self, pin):
        for step in (lambda: self.pin_step1(pin), self.pin_step2, self.pin_step3):
            code = step()
            if code != 200:
                return code
        return 200

    def verify(self):
        """pair-verify; True if the receiver accepted this device's key."""
        code, body = self.rtsp("POST", "/pair-verify", self.auth.verify1(), "application/octet-stream")
        if code != 200 or len(body) != 96:
            return False
        code, _ = self.rtsp("POST", "/pair-verify", self.auth.verify2(body[:32], body[32:]),
                            "application/octet-stream")
        return code == 200

    # --- commands ----------------------------------------------------------

    def setup(self):
        body = plistlib.dumps({"timingProtocol": "NTP"}, fmt=plistlib.FMT_BINARY)
        return self.rtsp("SETUP", "rtsp://test/1", body, BPLIST)[0]

    def play(self, url, uuid="test-uuid", session="test-session", start=0.0):
        body = plistlib.dumps({"uuid": uuid, "Content-Location": url, "clientProcName": "YouTube",
                               "Start-Position-Seconds": start}, fmt=plistlib.FMT_BINARY)
        return self.http("POST", "/play", body, BPLIST, session)[0]
