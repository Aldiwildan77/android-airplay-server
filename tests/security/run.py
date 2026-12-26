"""Attack and regression tests against the real app on an emulator (or a TV with adb).

    python run.py --package io.github.jqssun.airplay.secure

"client" connects through the emulator's port redirect and "stranger" through adb forward,
so the receiver sees two different addresses.
"""

import argparse
import http.server
import plistlib
import re
import socket
import struct
import subprocess
import sys
import threading
import time

from airplay_client import BPLIST, Client, Closed

CLIENT_PORT, STRANGER_PORT, MEDIA_PORT = 17000, 17001, 18099
CLASS = "io.github.jqssun.airplay"
hits = []


def adb(*args, check=True, timeout=30):
    r = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"adb {args}: {r.stderr or r.stdout}")
    return r.stdout.strip()


class Media(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        hits.append(self.path)
        try:
            super().do_GET()
        except ConnectionError:
            pass  # the player stops reading when a test ends

    def log_message(self, *args):
        pass


class App:
    def __init__(self, package):
        self.package = package

    def setting(self, key, value):
        adb("shell", "am", "broadcast", "-n", f"{self.package}/{CLASS}.SettingsReceiver",
            "-a", f"{CLASS}.SET_SETTING", "--es", "key", key, "--es", "value", value)

    def pid(self):
        return adb("shell", "pidof", self.package, check=False)

    def restart(self):
        adb("shell", "am", "force-stop", self.package)
        adb("shell", "am", "start", "-W", "-n", f"{self.package}/{CLASS}.MainActivity")
        for _ in range(40):
            try:
                c = Client("127.0.0.1", CLIENT_PORT, 2)
                ok = c.rtsp("GET", "/info")[0] == 200
                c.close()
                if ok:
                    return self.pid()
            except (Closed, OSError):
                pass
            time.sleep(0.25)
        raise RuntimeError("receiver did not start")

    def tap(self, text, last=False):
        x, y = self.find(text, last)
        adb("shell", "input", "tap", str(x), str(y))
        time.sleep(0.8)

    def find(self, text, last=False):
        """Where the first (or last) thing with this text is, after scrolling down to it."""
        for _ in range(8):
            adb("shell", "uiautomator", "dump", "/sdcard/ui.xml", check=False)
            xml = adb("shell", "cat", "/sdcard/ui.xml", check=False)
            found = re.findall(rf'text="{text}"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', xml)
            if found:
                x1, y1, x2, y2 = map(int, found[-1 if last else 0])
                return (x1 + x2) // 2, (y1 + y2) // 2
            adb("shell", "input", "swipe", "900", "800", "900", "500", "200")
            time.sleep(0.4)
        raise AssertionError(f"{text!r} is not on screen")

    def pin_on_screen(self, tries=8):
        for _ in range(tries):
            adb("shell", "uiautomator", "dump", "/sdcard/ui.xml", check=False)
            xml = adb("shell", "cat", "/sdcard/ui.xml", check=False)
            texts = re.findall(r'text="([^"]*)"', xml)
            for t in texts:
                if m := re.fullmatch(r"(?:\D*\s)?(\d ?\d ?\d ?\d)", t):
                    return m[1].replace(" ", "")
            time.sleep(0.4)
        return None


def client():
    return Client("127.0.0.1", CLIENT_PORT)


def stranger():
    return Client("127.0.0.1", STRANGER_PORT)


def outcome(fn):
    try:
        return fn()
    except Closed:
        return "closed"


def survives(app, pid, fn):
    """Run fn, then check that the same process still answers."""
    outcome(fn)
    time.sleep(1.5)
    return bool(pid) and app.pid() == pid


def paired(app):
    c = client()
    c.pin_start()
    pin = app.pin_on_screen()
    assert pin, "no PIN on screen"
    assert c.pair(pin) == 200, "pairing failed"
    assert c.verify(), "pair-verify failed"
    return c


def fetched(name, wait=4):
    end = time.time() + wait
    while time.time() < end:
        if any(name in h for h in hits):
            return True
        time.sleep(0.1)
    return False


MEDIA = f"http://10.0.2.2:{MEDIA_PORT}"


# --- attacks: a stranger on the Wi-Fi, PIN switched on -------------------------

def stranger_cannot_play_video(app, pid):
    code = outcome(lambda: stranger().play(f"{MEDIA}/clip.mp4?stranger"))
    got = fetched("?stranger")
    return code == 403 and not got, f"/play answered {code}, TV fetched the video: {got}"


def stranger_cannot_start_mirroring(app, pid):
    code = outcome(lambda: stranger().setup())
    return code == 470, f"SETUP without pairing answered {code}"


def old_pairing_does_not_skip_pin(app, pid):
    c = stranger()
    outcome(lambda: c.rtsp("POST", "/pair-setup", b"\1" * 32, "application/octet-stream"))
    accepted = outcome(c.verify)
    return accepted is not True, f"key accepted without PIN: {accepted}"


def proof_step_cannot_be_skipped(app, pid):
    c = stranger()
    c.pin_start()
    outcome(lambda: c.pin_step1("0000"))
    code = outcome(c.pin_step3_without_pin)
    accepted = outcome(c.verify)
    return code != 200 and accepted is not True, f"step 3 answered {code}, key accepted without PIN: {accepted}"


def ble_url_does_not_skip_pin(app, pid):
    code = outcome(lambda: stranger().request("SETUP", "/x?txtAirPlay", "RTSP/1.0")[0])
    return code == 470, f"SETUP marked as Bluetooth wake-up answered {code}"


def wrong_pins_are_limited(app, pid):
    c = stranger()
    c.pin_start()
    before = app.pin_on_screen()
    wrong = "1111" if before != "1111" else "2222"
    codes = []
    for _ in range(8):
        step = outcome(lambda: c.pin_step1(wrong))
        codes.append(step if step != 200 else ("tried", outcome(c.pin_step2)))
    tried = sum(isinstance(x, tuple) for x in codes)
    late = outcome(lambda: client().pair(before))
    return tried == 5 and late != 200, f"{tried} of 8 guesses were checked, old PIN afterwards: {late}"


def crash_test(name, fn):
    def run(app, pid):
        ok = survives(app, pid, lambda: fn(stranger()))
        return ok, "still running" if ok else "APP CRASHED"
    run.__name__ = name
    return run


def zero_key(c):
    c.pin_start()
    c.pin_step1("0000")
    c.pin_step2_zero_key()


def step3_first(c):
    return c.pin_step3_without_pin()


def hls_proxy_is_local_only(app, pid):
    code = outcome(lambda: client().request("GET", "/master.m3u8", "HTTP/1.1", {"Host": "tv"})[0])
    return code == 403, f"playlist request from the network answered {code}"


# --- a real device that enters the PIN -----------------------------------------

def owner_can_pair_and_play(app, pid):
    c = paired(app)
    setup = outcome(c.setup)
    video = client()
    code = outcome(lambda: video.play(f"{MEDIA}/clip.mp4?owner"))
    got = fetched("?owner", 8)
    time.sleep(3)
    return setup == 200 and code == 200 and got, f"SETUP {setup}, /play {code}, TV fetched the video: {got}"


def pairing_does_not_fail_at_random(app, pid):
    """The receiver picks random numbers for each pairing, and has to cope with all of them."""
    c, codes = client(), []
    c.pin_start()
    for _ in range(1000):
        codes.append(c.pin_step1())
    failed = sum(code != 200 for code in codes)
    return not failed, f"{failed} of {len(codes)} pairings refused"


def pin_leaves_the_screen_after_pairing(app, pid):
    paired(app)
    time.sleep(1)
    left = app.pin_on_screen(tries=1)
    return left is None, f"PIN still shown: {left}"


def owner_can_reconnect_without_pin(app, pid):
    c = paired(app)
    again = client()
    again.auth = c.auth
    ok = again.verify()
    return ok and again.setup() == 200, f"second connection with the same key accepted: {ok}"


def device_list_shows_the_name(app, pid):
    """The name comes with the session, which a real device may open on a later connection."""
    auth = paired(app).auth
    c = again(auth)
    c.verify()
    mirror_port(c)
    name = "Test sender"
    app.tap("Settings")
    app.find(name)
    return True, f"{name!r} is in the list"


def again(auth):
    """A new connection from a device that paired before."""
    c = client()
    c.auth = auth
    return c


def owner_stays_paired_after_restart(app, pid):
    auth = paired(app).auth
    app.restart()
    c = again(auth)
    ok, code = c.verify(), c.setup()
    return ok and code == 200, f"key accepted after a restart: {ok}, SETUP {code}"


def forgotten_device_needs_the_pin_again(app, pid):
    c = paired(app)
    before = c.setup()
    app.tap("Settings")
    app.tap("Forget")
    app.tap("Forget", last=True)
    time.sleep(1.5)
    try:
        cut_off = c.setup() != 200
    except Closed:
        cut_off = True
    d = again(c.auth)
    ok, code = d.verify(), d.setup()
    return before == 200 and cut_off and not ok and code == 470, \
        f"open connection cut off: {cut_off}, key accepted: {ok}, SETUP {code}"


def others_stay_out_while_owner_plays(app, pid):
    paired(app)
    code = outcome(lambda: stranger().play(f"{MEDIA}/clip.mp4?second"))
    return code == 403 and not fetched("?second", 2), f"/play from another address answered {code}"


def owner_can_play_youtube_style_video(app, pid):
    """The sender hands over playlists; the player reads them from the app's own proxy."""
    paired(app)
    events = client()
    events.request("POST", "/reverse", "HTTP/1.1", {"Upgrade": "PTTH/1.0", "Connection": "Upgrade",
                                                   "X-Apple-Purpose": "event", "X-Apple-Session-ID": "test-session"})
    v = client()
    v.play(f"{MEDIA}/master.m3u8", uuid="hls")

    def hand_over(name, text):
        body = plistlib.dumps({"type": "unhandledURLResponse", "params": {
            "FCUP_Response_URL": f"{MEDIA}/{name}", "FCUP_Response_Data": text.encode()}}, fmt=plistlib.FMT_BINARY)
        return v.http("POST", "/action", body, BPLIST)[0]
    hand_over("master.m3u8", "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=2000000,RESOLUTION=1280x720\n"
              f"{MEDIA}/video/index.m3u8\n")
    hand_over("video/index.m3u8", "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:20\n#EXT-X-MEDIA-SEQUENCE:0\n"
              f"#EXTINF:20.0,\n{MEDIA}/clip.ts\n#EXT-X-ENDLIST\n")
    got = fetched("clip.ts", 8)
    time.sleep(3)
    _, body = v.http("GET", "/playback-info")
    position = plistlib.loads(body).get("position", 0)
    return got and position > 0.5, f"TV fetched the video: {got}, playing at {position:.1f}s"


def bad_rates_do_not_crash(app, pid):
    paired(app)
    v = client()
    v.play(f"{MEDIA}/clip.mp4?rate", session="s", uuid="r")
    time.sleep(2)

    def send():
        for path in ("/rate?value=nan", "/rate?value=inf", "/rate?value=1e30", "/scrub?position=nan",
                     "/scrub?position=-5", "/rate?x", "/scrub?x"):
            v.http("POST", path, session="s")
    ok = survives(app, pid, send)
    return ok, "still running" if ok else "APP CRASHED"


def long_language_codes_do_not_crash(app, pid):
    """The YouTube 'pick another video' crash (issue #106)."""
    paired(app)
    v = client()
    v.play("https://video.example/master.m3u8", uuid="lang")
    media = "".join(
        f'#EXT-X-MEDIA:URI="https://video.example/{code}/a.m3u8",TYPE=AUDIO,GROUP-ID="1",DEFAULT={default},'
        f'NAME="{name}",LANGUAGE="{code}",YT-EXT-AUDIO-CONTENT-ID="{code}.1"\n'
        for code, name, default in (("zh-Hans", "中", "YES"), ("es-419", "Es", "NO"),
                                    ("sr-Latn-RS-x-longer-than-any-buffer-in-there", "Sr", "NO")))
    playlist = f"#EXTM3U\n{media}#EXT-X-STREAM-INF:BANDWIDTH=1,AUDIO=\"1\"\nhttps://video.example/v.m3u8\n"
    body = plistlib.dumps({"type": "unhandledURLResponse", "params": {
        "FCUP_Response_URL": "https://video.example/master.m3u8",
        "FCUP_Response_Data": playlist.encode()}}, fmt=plistlib.FMT_BINARY)
    ok = survives(app, pid, lambda: v.http("POST", "/action", body, BPLIST))
    return ok, "still running" if ok else "APP CRASHED"


# --- broken or hostile traffic ---------------------------------------------------

def server_answers():
    try:
        return Client("127.0.0.1", CLIENT_PORT, 4).rtsp("GET", "/info")[0] == 200
    except (Closed, OSError):
        return False


def half_a_request_does_not_freeze_the_server(app, pid):
    s = stranger()
    s.sock.sendall(b"G")
    time.sleep(0.5)
    ok = server_answers()
    s.close()
    return ok, f"others are still served: {ok}"


def idle_connections_do_not_lock_the_owner_out(app, pid):
    idle = []
    for _ in range(16):
        c = stranger()
        c.sock.settimeout(1)
        idle.append(c)
        try:
            c.rtsp("GET", "/info")
        except Closed:
            pass  # no room any more
    ok = server_answers()
    for c in idle:
        c.close()
    return ok, f"others are still served: {ok}"


def endless_request_is_cut_off(app, pid):
    s, sent = client(), 0  # not through adb, which goes on reading after the app has hung up
    s.sock.sendall(b"POST /pair-verify RTSP/1.0\r\nCSeq: 1\r\nContent-Length: 900000000\r\n\r\n")
    end, cut = time.time() + 15, False
    try:
        while time.time() < end:
            sent += s.sock.send(bytes(1 << 16))
    except socket.timeout:
        pass
    except OSError:
        cut = True
    s.close()
    return cut, f"cut off: {cut}, after sending {sent / (1 << 20):.1f} MB"


def mirror_port(c):
    """Start a mirroring session and return the port that takes its video."""
    c.rtsp("POST", "/fp-setup", b"FPLY\x03\x01\x01\0\0\0\0\x04\x02\0\0\xbb", "application/octet-stream")
    c.rtsp("POST", "/fp-setup", b"FPLY\x03\x01\x03\0\0\0\0\x98\0" + bytes(151), "application/octet-stream")

    def setup(values):
        return c.rtsp("SETUP", "rtsp://test/1", plistlib.dumps(values, fmt=plistlib.FMT_BINARY), BPLIST)
    code, _ = setup({"deviceID": c.device_id, "name": "Test sender", "model": "iPad0,0", "ekey": bytes(72),
                     "eiv": bytes(16), "et": 32, "timingProtocol": "NTP", "timingPort": 9})
    assert code == 200, f"SETUP answered {code}"
    code, body = setup({"streams": [{"type": 110, "streamConnectionID": 1}]})
    assert code == 200, f"stream SETUP answered {code}"
    return plistlib.loads(body)["streams"][0]["dataPort"]


def mirror_packet(size, body, option=(0x16, 1), kind=1):
    return (struct.pack("<I", size & 0xFFFFFFFF) + bytes([kind, 0, *option])).ljust(128, b"\0") + body


BAD_MIRROR_PACKETS = {
    "negative size": mirror_packet(-1, b""),
    "2 GB size": mirror_packet(0x7FFFFFFF, bytes(4096)),
    "tiny settings": mirror_packet(3, b"\1\2\3"),
    "H.264 settings longer than the packet": mirror_packet(16, b"\1\x64\0\x28\xff\xe1\x7f\xff".ljust(16, b"\0")),
    "H.264 settings with a negative length": mirror_packet(16, b"\1\x64\0\x28\xff\xe1\xff\xf0".ljust(16, b"\0")),
    "H.265 settings longer than the packet": mirror_packet(
        0x80, b"\0\0\0\0hvc1".ljust(0x75, b"\0") + b"\xa0\0\1\x7f\xff" + bytes(6), (0x1E, 1)),
    "H.265 settings that stop early": mirror_packet(12, b"\0\0\0\0hvc1\0\0\0\0", (0x1E, 1)),
    "empty picture": mirror_packet(4, bytes(4), (0, 0), 0),
}


def bad_mirror_packets_do_not_crash(app, pid):
    crashed = []
    for name, packet in BAD_MIRROR_PACKETS.items():
        c = paired(app)
        port = mirror_port(c)
        adb("emu", "redir", "add", f"tcp:{port}:{port}")
        try:
            with socket.create_connection(("127.0.0.1", port), 5) as s:
                s.sendall(packet)
                time.sleep(1.2)
        except OSError:
            pass
        adb("emu", "redir", "del", f"tcp:{port}")
        c.close()
        if app.pid() != pid:
            crashed.append(name)
            pid = app.restart()
    return not crashed, "still running" if not crashed else f"APP CRASHED on: {', '.join(crashed)}"


def stranger_cannot_send_mirror_video(app, pid):
    c = paired(app)
    port = mirror_port(c)
    adb("forward", f"tcp:{port}", f"tcp:{port}")
    try:
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            s.settimeout(3)
            s.sendall(mirror_packet(3, b"\1\2\3"))
            try:
                refused = s.recv(1) == b""
            except ConnectionError:
                refused = True
            except socket.timeout:
                refused = False
    finally:
        adb("forward", "--remove", f"tcp:{port}")
    return refused and app.pid() == pid, f"connection from another address refused: {refused}"


def odd_requests_from_a_paired_device_do_not_crash(app, pid):
    def bp(value):
        return plistlib.dumps(value, fmt=plistlib.FMT_BINARY)
    bodies = [b"", b"\0", b"bplist00", bytes(64), bp({}), bp([]), bp("x"), bp({"type": 1, "params": 2}),
              bp({"streams": 1}), bp({"streams": [{}]}), bp({"streams": [{"type": 96}]}), bp({"streams": [{"type": 110}]}),
              bp({"eiv": b"1", "ekey": b"1"}), bp({"eiv": b"1", "ekey": b"1", "name": "x", "deviceID": 5}),
              bp({"eiv": bytes(16), "ekey": bytes(72), "timingProtocol": 5}),
              bp({"uuid": 1, "Content-Location": 2}), bp({"Content-Location": "x"}), bp({"type": "unhandledURLResponse"}),
              bp({"type": "unhandledURLResponse", "params": {}}), bp({"type": "playlistRemove", "params": {}}),
              bp({"type": "playlistInsert", "params": {"item": {}}})]
    rtsp = [("SETUP", "rtsp://t/1"), ("TEARDOWN", "rtsp://t/1"), ("RECORD", "rtsp://t/1"), ("FLUSH", "rtsp://t/1"),
            ("GET_PARAMETER", "rtsp://t/1"), ("SET_PARAMETER", "rtsp://t/1"), ("POST", "/fp-setup"),
            ("POST", "/pair-setup"), ("POST", "/pair-verify"), ("POST", "/feedback"), ("POST", "/audioMode"),
            ("POST", "/pair-setup-pin"), ("GET", "/info"), ("OPTIONS", "*")]
    web = [("POST", "/play"), ("POST", "/action"), ("POST", "/stop"), ("POST", "/rate?value=1"), ("POST", "/reverse"),
           ("POST", "/scrub?position=1"), ("GET", "/scrub"), ("GET", "/playback-info"), ("GET", "/server-info"),
           ("PUT", "/setProperty?selectedMediaArray"), ("PUT", "/setProperty?"), ("POST", "/getProperty?x"),
           ("POST", "/getProperty?")]
    auth, bad = paired(app).auth, []
    for kind, targets in (("rtsp", rtsp), ("http", web)):
        for method, url in targets:
            for body in bodies:
                try:
                    c = again(auth)
                    c.sock.settimeout(0.6)
                    if kind == "rtsp":
                        c.verify()
                        for ctype in (BPLIST, "text/parameters"):
                            c.rtsp(method, url, body, ctype)
                    else:
                        c.http(method, url, body, BPLIST)
                except (Closed, OSError, ValueError, IndexError):
                    pass
                finally:
                    c.close()
            if app.pid() != pid:
                bad.append(f"{method} {url}")
                pid = app.restart()
                again(auth).verify()
    return not bad, "still running" if not bad else f"APP CRASHED on: {', '.join(bad)}"


TESTS = [
    stranger_cannot_play_video,
    stranger_cannot_start_mirroring,
    old_pairing_does_not_skip_pin,
    proof_step_cannot_be_skipped,
    ble_url_does_not_skip_pin,
    wrong_pins_are_limited,
    hls_proxy_is_local_only,
    crash_test("bad_scrub_does_not_crash", lambda c: c.http("POST", "/scrub?x")),
    crash_test("bad_rate_does_not_crash", lambda c: c.http("POST", "/rate?x")),
    crash_test("zero_pin_key_does_not_crash", zero_key),
    crash_test("pin_steps_out_of_order_do_not_crash", step3_first),
    owner_can_pair_and_play,
    pairing_does_not_fail_at_random,
    pin_leaves_the_screen_after_pairing,
    owner_can_reconnect_without_pin,
    owner_stays_paired_after_restart,
    device_list_shows_the_name,
    forgotten_device_needs_the_pin_again,
    others_stay_out_while_owner_plays,
    owner_can_play_youtube_style_video,
    bad_rates_do_not_crash,
    long_language_codes_do_not_crash,
    half_a_request_does_not_freeze_the_server,
    idle_connections_do_not_lock_the_owner_out,
    endless_request_is_cut_off,
    stranger_cannot_send_mirror_video,
    bad_mirror_packets_do_not_crash,
    odd_requests_from_a_paired_device_do_not_crash,
]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--package", required=True)
    p.add_argument("--media-dir", required=True, help="folder with clip.mp4")
    p.add_argument("--only", default="", help="parts of test names, separated by commas")
    a = p.parse_args()

    adb("forward", f"tcp:{STRANGER_PORT}", "tcp:7000")
    adb("emu", "redir", "add", f"tcp:{CLIENT_PORT}:7000", check=False)
    handler = lambda *x: Media(*x, directory=a.media_dir)
    threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", MEDIA_PORT), handler).serve_forever,
                     daemon=True).start()

    app = App(a.package)
    app.setting("require_pin", "true")
    failed = 0
    for test in TESTS:
        if not any(word in test.__name__ for word in a.only.split(",")):
            continue
        hits.clear()
        pid = app.restart()
        try:
            ok, detail = test(app, pid)
            result = "PASS" if ok else "FAIL"
        except Exception as e:  # the test itself broke, which says nothing about the app
            result, detail = "ERROR", f"{type(e).__name__}: {e}"
        failed += result != "PASS"
        print(f"{result:<5} {test.__name__:<40} {detail}", flush=True)
    print(f"\n{failed} failed or broken")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
