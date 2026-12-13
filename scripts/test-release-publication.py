#!/usr/bin/env python3
"""Exercise the real publication shell block without signing keys or GitHub writes."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def workflow_step(name):
    lines = (ROOT / ".github/workflows/release.yml").read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
    start = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |") + 1
    script = []
    for line in lines[start:]:
        if line and not line.startswith("          "):
            break
        script.append(line[10:])
    return "\n".join(script)


class StoreNotesTest(unittest.TestCase):
    def test_stage_play_notes_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
            (root / "app").mkdir()
            (root / "app/build.gradle.kts").write_text("    versionCode = 123\n")
            play = root / "store/play/en-US/changelogs/123.txt"
            ky = root / "fastlane/metadata/android/en-US/changelogs/123.txt"
            for path in (play, ky):
                path.parent.mkdir(parents=True)
            staged = root / "play/whatsnew/whatsnew-en-US"
            script = workflow_step("Check both stores and stage Krotri Play notes")

            def stage():
                return subprocess.run(["bash", "-e", "-c", script], cwd=root,
                                      capture_output=True, text=True)

            ky.write_text("Ky notes")
            self.assertNotEqual(stage().returncode, 0)
            for invalid in ("  ", "x" * 501):
                play.write_text(invalid)
                self.assertNotEqual(stage().returncode, 0)
            play.write_text("Krotri notes")
            ky.unlink()
            self.assertNotEqual(stage().returncode, 0)
            self.assertFalse(staged.exists())
            ky.write_text("Ky notes")
            result = stage()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(staged.read_text(), "Krotri notes")


class ReleaseAssetsTest(unittest.TestCase):
    def test_stage_both_brands_for_github_and_fdroid(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            signer = root / "build-tools/fixture/apksigner"
            signer.parent.mkdir(parents=True)
            signer.write_text("#!/bin/sh\necho 'certificate SHA-256 digest: abc123'\n")
            signer.chmod(0o755)
            expected = {}
            build = workflow_step("Build signed APKs and the Play bundle")
            for brand, prefix in (("ky", "kyauth"), ("krotri", "krotri-auth")):
                for channel in ("github", "fdroid"):
                    variant = brand + channel.capitalize()
                    self.assertIn(f"assemble{brand.capitalize()}{channel.capitalize()}Release", build)
                    apk = root / f"app/build/outputs/apk/{variant}/release/app-{brand}-{channel}-release.apk"
                    apk.parent.mkdir(parents=True)
                    apk.write_text(variant)
                    expected[f"{prefix}-v1-{channel}.apk"] = variant
            env = dict(os.environ, ANDROID_HOME=directory, GITHUB_ENV=str(root / "env"),
                       GITHUB_REF_NAME="v1")
            subprocess.run(["bash", "-eo", "pipefail", "-c", workflow_step("Verify and stage")],
                           cwd=root, env=env, check=True)
            dist = root / "dist"
            self.assertEqual({apk.name: apk.read_text() for apk in dist.glob("*.apk")}, expected)
            sums = (dist / "SHA256SUMS").read_text().splitlines()
            self.assertEqual({line.split()[1] for line in sums}, {"./" + name for name in expected})
            subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=dist, check=True)


class PublicationTest(unittest.TestCase):
    def run_publication(self, exists, upload_exit=0):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "dist").mkdir()
            (work / "dist/artifact.apk").write_text("fixture")
            gh = work / "gh"
            gh.write_text("""#!/usr/bin/env python3
import json, os, sys
with open(os.environ["CALLS"], "a") as out:
    out.write(json.dumps(sys.argv[1:]) + "\\n")
command = sys.argv[1:3]
exists = os.environ["EXISTS"] == "1"
if command == ["release", "view"]:
    sys.exit(0 if exists else 1)
if command == ["release", "create"]:
    # GitHub permits a second draft for a tag that already has a published release.
    sys.exit(2 if exists and "--draft" not in sys.argv else 0)
if command == ["release", "upload"]:
    sys.exit(int(os.environ["UPLOAD_EXIT"]))
sys.exit(3)
""")
            gh.chmod(0o700)
            env = dict(os.environ, PATH=str(work) + os.pathsep + os.environ["PATH"],
                       CALLS=str(work / "calls"), EXISTS=str(int(exists)),
                       UPLOAD_EXIT=str(upload_exit), GITHUB_REF_NAME="v0.6.1",
                       TAG="v0.6.1", GITHUB_REPOSITORY="Busnes-app/fixture",
                       RUNNER_TEMP=str(work), DIGEST="0" * 64)
            result = subprocess.run(["bash", "-e", "-c", workflow_step("Publish release")],
                                    cwd=work, env=env, capture_output=True, text=True)
            calls = [json.loads(line) for line in (work / "calls").read_text().splitlines()]
            return result, calls

    def test_existing_release_receives_assets(self):
        result, calls = self.run_publication(True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([call[:2] for call in calls],
                         [["release", "view"], ["release", "upload"]])

    def test_new_release_keeps_publication_mode(self):
        result, calls = self.run_publication(False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-1][:2], ["release", "create"])
        self.assertEqual("--draft" in calls[-1], False)

    def test_asset_collision_fails_without_overwriting_or_creating(self):
        result, calls = self.run_publication(True, upload_exit=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls[-1][:2], ["release", "upload"])
        self.assertNotIn("--clobber", calls[-1])
        self.assertNotIn(["release", "create"], [call[:2] for call in calls])


if __name__ == "__main__":
    unittest.main()

