"""Attack and regression tests against the real app on an emulator (or a TV with adb).

    python run.py --package io.github.jqssun.airplay.secure

"client" connects through the emulator's port redirect and "stranger" through adb forward,
so the receiver sees two different addresses.
"""

import argparse
import http.server
import plistlib
import re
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
    pin_leaves_the_screen_after_pairing,
    owner_can_reconnect_without_pin,
    others_stay_out_while_owner_plays,
    owner_can_play_youtube_style_video,
    bad_rates_do_not_crash,
    long_language_codes_do_not_crash,
]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--package", required=True)
    p.add_argument("--media-dir", required=True, help="folder with clip.mp4")
    p.add_argument("--only", default="")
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
        if a.only not in test.__name__:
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
