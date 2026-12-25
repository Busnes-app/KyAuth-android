"""capture-screenshots.sh starts the app a second time only for a window Android left transparent, and only once."""
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAIN = "org.kysecurity.authenticator/org.kysecurity.authenticator.MainActivity"

# `drawn-from`: the start of the app from which on it is visible. `reason`: why SurfaceFlinger doesn't show it before.
# The first tap ends the capture with 9: these tests are about the first screen.
ADB = r"""#!/bin/bash
starts=$(cat "$S/starts" 2>/dev/null | wc -l)
case "$*" in
    *"am start -W"*) echo x >>"$S/starts" ;;
    *"cat /sdcard/window_dump.xml") cat "$S/window.xml" ;;
    *"exec-out screencap") if [ "$starts" -ge "$(cat "$S/drawn-from")" ]; then cat "$S/white"; else cat "$S/black"; fi ;;
    *"exec-out screencap -p") echo png ;;
    *"dumpsys SurfaceFlinger")
        echo "  Layer [93] com.example/com.example.MainActivity#93"
        echo "    invisible reason=alpha = 0 and no blur"
        echo "  Layer [3806] MAIN#3806"
        echo "    $(cat "$S/reason")" ;;
    *"input tap"*) exit 9 ;;
esac
""".replace("MAIN", MAIN)


class FirstScreenTest(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        for part in ("scripts/capture-screenshots.sh", "app/brand-build.json"):
            (self.dir / part).parent.mkdir(exist_ok=True)
            shutil.copy(ROOT / part, self.dir / part)
        apk = self.dir / "app/build/outputs/apk/kyFdroid/debug/app-ky-fdroid-debug.apk"
        apk.parent.mkdir(parents=True)
        apk.touch()
        adb = self.dir / "bin/adb"
        adb.parent.mkdir()
        adb.write_text(ADB)
        adb.chmod(0o755)
        operator = json.loads((ROOT / "app/brand-build.json").read_text())["strings"]["operatorLine"]
        texts = "".join(f'<node text="{text}" bounds="[0,0][2,2]"/>' for text in (operator, "Enter code manually"))
        (self.dir / "window.xml").write_text(f"<?xml version='1.0'?><hierarchy>{texts}</hierarchy>")
        header = (10).to_bytes(4, "little") * 2 + bytes(8)
        (self.dir / "black").write_bytes(header + b"\0\0\0\xff" * 100)
        (self.dir / "white").write_bytes(header + b"\xff" * 400)

    def capture(self, drawn_from, reason="invisible reason=alpha = 0 and no blur"):
        """Returns the exit code, how often the app was started and what was said."""
        (self.dir / "drawn-from").write_text(str(drawn_from))
        (self.dir / "reason").write_text(reason)
        env = dict(os.environ, S=str(self.dir), PATH=f"{self.dir / 'bin'}:{os.environ['PATH']}", DRAW_LIMIT="1")
        result = subprocess.run(
            [self.dir / "scripts/capture-screenshots.sh", "emulator-5554", "KyFdroid"], env=env, capture_output=True, text=True, timeout=60,
        )
        return result.returncode, len((self.dir / "starts").read_text().splitlines()), result.stdout + result.stderr

    def test_a_drawn_screen_starts_the_app_once(self):
        code, starts, said = self.capture(drawn_from=1)
        self.assertEqual((9, 1), (code, starts), said)
        self.assertNotIn("App started again", said)

    def test_a_transparent_window_starts_the_app_again_and_says_so(self):
        code, starts, said = self.capture(drawn_from=2)
        self.assertEqual((9, 2), (code, starts), said)
        self.assertEqual(1, said.count("::warning title=App started again::"), said)

    def test_a_window_that_stays_transparent_fails(self):
        code, starts, said = self.capture(drawn_from=99)
        self.assertEqual((3, 2), (code, starts), said)
        self.assertIn("The screen stayed black", said)

    def test_a_black_window_that_is_shown_fails_at_once(self):
        for reason in ("bounds={0,0,2400,1080}", "invisible reason=hidden by parent or layer flag"):
            with self.subTest(reason):
                (self.dir / "starts").unlink(missing_ok=True)
                code, starts, said = self.capture(drawn_from=2, reason=reason)
                self.assertEqual((3, 1), (code, starts), said)
                self.assertIn("The screen stayed black", said)


if __name__ == "__main__":
    unittest.main()
