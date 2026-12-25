"""capture-screenshots.sh waits for a drawn screen, tells a wrong screen from a lost connection and keeps the evidence."""
import json
import os
import pathlib
import shutil
import struct
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("capture-screenshots.sh")
BRAND = SCRIPT.parent.parent / "app" / "brand-build.json"

# Every raw picture is black as long as `black` holds lines (one is used up per picture); `endless` keeps it black.
# `drawn-from-start` is the start of the app from which on it is drawn; `layers` is what SurfaceFlinger says of its window.
# `offline-after` is the number of `cat window_dump.xml` calls after which adb loses the device.
ADB = r"""#!/bin/bash
shift 2
echo "$*" >>"$S/calls"
[ ! -e "$S/offline" ] || { echo "adb: device offline" >&2; exit 1; }
case "$*" in
    "exec-out screencap")
        if [ -e "$S/endless" ]; then cat "$S/black.raw"
        elif [ -e "$S/drawn-from-start" ] && [ "$(grep -c "am start" "$S/calls")" -lt "$(cat "$S/drawn-from-start")" ]; then cat "$S/black.raw"
        elif [ -s "$S/black" ]; then sed -i.old 1d "$S/black"; cat "$S/black.raw"
        else cat "$S/drawn.raw"; fi ;;
    "exec-out screencap -p") [ -e "$S/empty" ] || echo png ;;
    "exec-out cat /sdcard/window_dump.xml")
        if [ -e "$S/offline-after" ] && [ "$(grep -c "cat .*window_dump.xml" "$S/calls")" -gt "$(cat "$S/offline-after")" ]; then
            touch "$S/offline"; echo "adb: device offline" >&2; exit 1
        fi
        [ ! -e "$S/hang" ] || exec /bin/sleep 60
        cat "$S/screen.xml" ;;
    "logcat -d") echo "device log" ;;
    "shell dumpsys window; dumpsys SurfaceFlinger") echo "windows" ;;
    "shell dumpsys SurfaceFlinger") [ ! -e "$S/layers" ] || cat "$S/layers" ;;
    "shell wm size") echo "Physical size: 1080x2400" ;;
    "shell wm density") echo "Physical density: 420" ;;
esac
"""

TRANSPARENT = "invisible reason=alpha = 0 and no blur"


def picture(app, toast=b"\xf9\xf9\xff\xff"):
    """A raw picture with a light toast in 5 % of its rows, as in the black pictures seen in CI."""
    width, height = 54, 120
    rows = [(toast if 100 <= y < 106 else app) * width for y in range(height)]
    return struct.pack("<IIII", width, height, 1, 1) + b"".join(rows)


class CaptureTest(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        brand = json.loads(BRAND.read_text())
        name = brand["products"]["kyauth"]["native"]["name"]
        self.texts = [
            brand["strings"]["operatorLine"], "Enter code manually", "Pairing Token or PIN", "Try demo", "Appearance",
            "Theme", "Busnes", f"About {name}", "MIT", "Lock", "Unlock",
        ]
        self.put("scripts/capture-screenshots.sh", SCRIPT.read_text())
        self.put("app/brand-build.json", BRAND.read_text())
        self.put("app/build/outputs/apk/kyFdroid/debug/app-ky-fdroid-debug.apk", "")
        self.put("bin/adb", ADB)
        self.put("bin/sleep", "#!/bin/sh\n")
        self.show(self.texts)
        (self.dir / "black.raw").write_bytes(picture(b"\0\0\0\xff"))
        (self.dir / "drawn.raw").write_bytes(picture(b"\x18\x23\x26\xff"))  # the dark theme's background

    def put(self, name, text=""):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)

    def show(self, texts):
        nodes = "".join(f'<node text="{text}" bounds="[0,0][10,10]"/>' for text in texts)
        self.put("screen.xml", f"<?xml version='1.0'?><hierarchy>{nodes}</hierarchy>")

    def capture(self, *limit):
        env = dict(os.environ, S=str(self.dir), PATH=f"{self.dir / 'bin'}:{os.environ['PATH']}", DRAW_LIMIT="2")
        return subprocess.run(
            [*limit, "bash", self.dir / "scripts/capture-screenshots.sh", "emulator-5554", "KyFdroid"],
            env=env, capture_output=True, text=True, timeout=100,
        )

    def evidence(self):
        return {path.name: path.read_text() for path in self.dir.glob("build/screenshots/ky-failed/*/*")}

    def assert_wrong_screen(self, result, message):
        self.assertEqual(3, result.returncode, result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual({"logcat.txt": "device log\n", "last-screen.png": "png\n", "windows.txt": "windows\n"}, self.evidence())

    def test_a_good_capture_takes_every_picture_and_leaves_no_evidence(self):
        result = self.capture()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(32, len(list(self.dir.glob("build/screenshots/ky/*/*.png"))))
        self.assertEqual({}, self.evidence())

    def test_it_waits_until_the_screen_is_drawn(self):
        self.put("black", "x\nx\nx\n")
        result = self.capture()
        self.assertEqual(0, result.returncode, result.stderr)
        calls = (self.dir / "calls").read_text().splitlines()
        self.assertEqual(4, calls[:calls.index("exec-out screencap -p")].count("exec-out screencap"))

    def test_a_screen_that_stays_black_is_an_error(self):
        self.put("endless")
        self.assert_wrong_screen(self.capture(), "The screen stayed black: ")
        self.assertEqual([], list(self.dir.glob("build/screenshots/ky/*/*.png")))

    def layers(self, reason):
        """What SurfaceFlinger lists in CI, beside another app's transparent window."""
        self.put("layers", "".join(f"  Layer [{number}] {name}#{number}\n    {why}\n" for number, name, why in (
            (93, "com.example/com.example.MainActivity", TRANSPARENT),
            (3806, "org.kysecurity.authenticator/org.kysecurity.authenticator.MainActivity", reason),
        )))

    def starts(self):
        return (self.dir / "calls").read_text().count("shell am start -W")

    def test_a_window_left_transparent_starts_the_app_again_and_says_so(self):
        self.layers(TRANSPARENT)
        self.put("drawn-from-start", "2")
        result = self.capture()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(5, self.starts())  # one for each of the four profiles, and one more
        self.assertEqual(1, result.stdout.count("::warning title=App started again::"), result.stdout)

    def test_a_window_that_stays_transparent_is_an_error(self):
        self.layers(TRANSPARENT)
        self.put("endless")
        self.assert_wrong_screen(self.capture(), "The screen stayed black: ")
        self.assertEqual(2, self.starts())

    def test_a_black_window_that_is_not_transparent_is_an_error_at_once(self):
        self.layers("bounds={0,0,2400,1080}")
        self.put("drawn-from-start", "2")
        self.assert_wrong_screen(self.capture(), "The screen stayed black: ")
        self.assertEqual(1, self.starts())

    def test_a_missing_text_is_an_error(self):
        self.show([text for text in self.texts if text != "Pairing Token or PIN"])
        self.assert_wrong_screen(self.capture(), "Timed out waiting for text: Pairing Token or PIN")

    def test_a_missing_button_is_an_error(self):
        self.show([text for text in self.texts if text != "Enter code manually"])
        self.assert_wrong_screen(self.capture(), "Could not find UI node matching: Enter code manually")

    def test_an_empty_picture_is_an_error(self):
        self.put("empty")
        result = self.capture()
        self.assertEqual(3, result.returncode, result.stderr)
        self.assertIn("Empty screenshot: ", result.stderr)

    def test_the_time_limit_of_ci_leaves_the_evidence(self):
        self.put("hang")
        result = self.capture("timeout", "2")
        self.assertEqual(124, result.returncode, result.stderr)
        self.assertEqual("device log\n", self.evidence().get("logcat.txt"))

    def test_a_lost_connection_ends_at_once_with_the_error_of_adb(self):
        # First while a text is awaited, then in open_settings_from_vault, where a missing text alone is no failure.
        for calls in (0, 3):
            with self.subTest(calls=calls):
                for name in ("offline", "calls"):
                    (self.dir / name).unlink(missing_ok=True)
                self.put("offline-after", str(calls))
                result = self.capture()
                self.assertEqual(1, result.returncode, result.stderr)
                self.assertIn("adb: device offline", result.stderr)
                self.assertNotIn("Timed out", result.stderr)


if __name__ == "__main__":
    unittest.main()
