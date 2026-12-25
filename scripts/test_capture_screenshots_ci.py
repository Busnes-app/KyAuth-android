"""capture-screenshots-ci.sh repeats the capture once after a lost emulator, and never after another failure."""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).with_name("capture-screenshots-ci.sh")

# State is one file each: `device` (up, offline or frozen), `connection` (adb's number for it), `crashes`, `runs`, `emulators`.
ADB = r"""#!/bin/bash
state=$(cat "$S/device")
case "$*" in
    "devices -l") [ "$state" != up ] || echo "emulator-5554          device product:x transport_id:$(cat "$S/connection")" ;;
    kill-server) echo x >>"$S/adb-restarts" ;;
    start-server) [ ! -e "$S/adb-restart-helps" ] || echo up >"$S/device" ;;
    *getprop*)
        [ "$state" != frozen ] || exec sleep 60
        [ "$state" = up ] || { echo "adb: device offline" >&2; exit 1; }
        echo 1 ;;
    *"logcat -b crash -c") : >"$S/crashes" ;;
    *"logcat -d -b crash") [ ! -e "$S/no-crash-log" ] || { echo "logcat: Unable to open log device" >&2; exit 1; }; cat "$S/crashes" ;;
esac
"""
EMULATOR = """#!/bin/bash
echo "$*" >>"$S/emulators"
[ -e "$S/emulator-broken" ] || echo up >"$S/device"
"""


class CaptureOnCiTest(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        shutil.copy(SCRIPT, self.dir)
        self.put("bin/adb", ADB)
        self.put("bin/pkill", "#!/bin/sh\n")
        self.put("sdk/emulator/emulator", EMULATOR)
        self.set("device", "up")
        self.set("connection", "1")

    def put(self, name, text):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)

    def set(self, name, text=""):
        (self.dir / name).write_text(text + "\n")

    def lines(self, name):
        path = self.dir / name
        return path.read_text().splitlines() if path.exists() else []

    def run_with(self, first, second="exit 0"):
        """Runs the script with a capture that does [first], then [second]."""
        self.put("capture-screenshots.sh", f"""#!/bin/bash
echo "$*" >>"$S/runs"
if [ "$(wc -l <"$S/runs")" -eq 1 ]; then {first}
else {second}
fi
""")
        env = dict(
            os.environ, S=str(self.dir), PATH=f"{self.dir / 'bin'}:{os.environ['PATH']}", ANDROID_HOME=str(self.dir / "sdk"),
            RUNNER_TEMP=str(self.dir), CAPTURE_LIMIT="2", ADB_WAIT="1", BOOT_WAIT="3",
        )
        return subprocess.run(
            [self.dir / SCRIPT.name, "emulator-5554", "KrotriPlay"], env=env, capture_output=True, text=True, timeout=100,
        )

    def assert_result(self, result, code, runs, repeated):
        said = result.stdout + result.stderr
        self.assertEqual(code, result.returncode, said)
        self.assertEqual(["emulator-5554 KrotriPlay"] * runs, self.lines("runs"), said)
        self.assertEqual(repeated, "::warning title=Screenshots repeated::" in result.stdout, said)

    def test_a_good_capture_runs_once(self):
        self.assert_result(self.run_with("exit 0"), 0, 1, False)

    def test_a_failing_capture_fails_at_once(self):
        result = self.run_with('echo "Timed out waiting for text: Pairing Token or PIN" >&2; exit 7')
        self.assert_result(result, 7, 1, False)
        self.assertIn("Timed out waiting for text", result.stderr)
        self.assertEqual([], self.lines("adb-restarts"))

    def test_an_emulator_that_answers_after_an_adb_restart_is_started_again_too(self):
        self.set("adb-restart-helps")
        self.assert_result(self.run_with('echo offline >"$S/device"; echo "adb: device offline" >&2; exit 1'), 0, 2, True)
        self.assertEqual(1, len(self.lines("emulators")))

    def test_a_wrong_screen_is_never_repeated_even_if_the_connection_was_lost(self):
        self.set("adb-restart-helps")
        lose = 'echo offline >"$S/device"; echo "The screen stayed black: 01-signin.png" >&2; echo "adb: device offline" >&2; exit 3'
        self.assert_result(self.run_with(lose), 3, 1, False)

    def test_a_crash_of_the_app_is_not_repeated(self):
        crashes = {
            "Java": "E AndroidRuntime: Process: org.kysecurity.authenticator, PID: 4711",
            "native": "F DEBUG   : pid: 4711, tid: 4711, name: authenticator  >>> org.kysecurity.authenticator <<<",
        }
        for kind, line in crashes.items():
            with self.subTest(kind):
                self.set("connection", "1")
                (self.dir / "runs").unlink(missing_ok=True)
                result = self.run_with(f'echo "{line}" >>"$S/crashes"; echo 2 >"$S/connection"; exit 255')
                self.assert_result(result, 255, 1, False)
                self.assertIn("the app crashed", result.stderr)
                self.assertEqual([], self.lines("emulators"))

    def test_other_crashes_do_not_stop_the_repeat(self):
        self.set("crashes", "E AndroidRuntime: Process: org.kysecurity.authenticator, PID: 1 (before the screenshots)")
        lose = 'echo "E AndroidRuntime: Process: com.android.systemui, PID: 9" >>"$S/crashes"; echo 2 >"$S/connection"; exit 255'
        self.assert_result(self.run_with(lose), 0, 2, True)

    def test_an_unreadable_crash_log_is_not_repeated(self):
        self.set("no-crash-log")
        result = self.run_with('echo 2 >"$S/connection"; exit 255')
        self.assert_result(result, 255, 1, False)
        self.assertIn("the crash log can't be read", result.stderr)

    def test_a_connection_that_came_back_by_itself_is_repeated(self):
        self.assert_result(self.run_with('echo 2 >"$S/connection"; exit 255'), 0, 2, True)
        self.assertEqual(1, len(self.lines("emulators")))

    def test_a_dead_emulator_is_started_again(self):
        self.assert_result(self.run_with('echo offline >"$S/device"; echo "adb: device offline" >&2; exit 1'), 0, 2, True)
        self.assertEqual(1, len(self.lines("emulators")))
        self.assertIn("-port 5554 -avd test", self.lines("emulators")[0])

    def test_a_frozen_emulator_ends_at_the_time_limit_and_is_started_again(self):
        # `answers` waits 15 s for a frozen device; a shorter timeout keeps the test quick.
        script = self.dir / SCRIPT.name
        script.write_text(script.read_text().replace("timeout 15 ", "timeout 1 "))
        self.assert_result(self.run_with('echo frozen >"$S/device"; sleep 60'), 0, 2, True)
        self.assertEqual(1, len(self.lines("emulators")))

    def test_a_capture_that_hangs_on_a_working_device_is_not_repeated(self):
        self.assert_result(self.run_with("sleep 60"), 124, 1, False)

    def test_a_second_failure_is_final(self):
        self.set("adb-restart-helps")
        lose = 'echo offline >"$S/device"; echo "adb: device offline" >&2; exit 1'
        self.assert_result(self.run_with(lose, lose), 1, 2, True)

    def test_a_real_error_in_the_repeat_fails(self):
        self.set("adb-restart-helps")
        result = self.run_with('echo offline >"$S/device"; echo "adb: device offline" >&2; exit 1', 'echo "Missing screenshot" >&2; exit 5')
        self.assert_result(result, 5, 2, True)

    def test_an_emulator_that_stays_away_fails(self):
        self.set("emulator-broken")
        result = self.run_with('echo offline >"$S/device"; echo "adb: device offline" >&2; exit 1')
        self.assert_result(result, 1, 1, False)
        self.assertIn("The emulator did not come back.", result.stderr)


if __name__ == "__main__":
    unittest.main()
