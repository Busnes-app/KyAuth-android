#!/usr/bin/env python3
"""Exercise the real KyAuth release notes, staging, and publication blocks without keys or GitHub writes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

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
            staged = root / "play-meta/whatsnew/whatsnew-en-US"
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


class SignedBundleTest(unittest.TestCase):
    """Runs the bundle check of the signing step against rows in jarsigner's own column format."""

    FINGERPRINT = "ab" * 32

    def check(self, flags):
        script = workflow_step("Sign Play bundle and all four APKs and verify signatures and certificate fingerprint")
        head = 'python3 - "${aab_out}" "${EXPECTED_CERT_SHA256}" <<\'PY\'\n'
        self.assertEqual(script.count(head), 1)
        block = script.split(head, 1)[1].split("\nPY\n", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sizes = {"small.pb": 628, "five.pb": 99999, "six.dex": 100000, "seven.dex": 2250224, "map file": 21702864}
            with zipfile.ZipFile(root / "app.aab", "w") as bundle:
                for name in sizes:
                    bundle.writestr(name, "x")
            rows = [f"{flags.get(name, 'sm')}    {size:>6} Wed Dec 31 19:00:00 EST 1969 {name}"
                    for name, size in sizes.items()]
            (root / "rows").write_text("\n".join(rows + ["", "jar verified.", ""]))
            (root / "bin").mkdir()
            for tool, body in (("jarsigner", f"cat '{root}/rows'"), ("keytool", f"echo 'SHA256: {self.FINGERPRINT}'")):
                (root / "bin" / tool).write_text(f"#!/bin/sh\n{body}\n")
                (root / "bin" / tool).chmod(0o755)
            return subprocess.run(
                [sys.executable, "-c", block, str(root / "app.aab"), self.FINGERPRINT],
                env=dict(os.environ, PATH=f"{root}/bin:{os.environ['PATH']}"), capture_output=True, text=True,
            )

    def test_reads_entries_of_every_size(self):
        result = self.check({})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("5 entries signed", result.stdout)

    def test_refuses_an_entry_that_is_not_signed(self):
        for name in ("small.pb", "seven.dex"):
            for flags in ("? ", "  ", " m"):
                result = self.check({name: flags})
                self.assertNotEqual(result.returncode, 0, (name, flags))
                self.assertIn(name, result.stderr)

    def test_apksigner_writes_no_extra_file(self):
        # With v4 on, apksigner leaves an .idsig beside each APK, and publishing accepts only the listed assets.
        script = workflow_step("Sign Play bundle and all four APKs and verify signatures and certificate fingerprint")
        self.assertEqual(script.count('"${apksigner}" sign'), 1)
        self.assertIn("--v4-signing-enabled false", script)


class ReleaseAssetsTest(unittest.TestCase):
    def test_stage_all_five_unsigned_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = workflow_step("Build unsigned APKs and Play bundle")
            self.assertIn("bundleKrotriPlayRelease", build)
            aab = root / "app/build/outputs/bundle/krotriPlayRelease/app-krotri-play-release.aab"
            aab.parent.mkdir(parents=True)
            aab.write_text("aab")
            mapping = root / "app/build/outputs/mapping/krotriPlayRelease/mapping.txt"
            mapping.parent.mkdir(parents=True)
            mapping.write_text("map")
            (root / "play-meta").mkdir()

            expected = {"krotri-auth-v1-play-unsigned.aab": "aab"}
            for brand, prefix in (("ky", "kyauth"), ("krotri", "krotri-auth")):
                for channel in ("github", "fdroid"):
                    variant = brand + channel.capitalize()
                    self.assertIn(f"assemble{brand.capitalize()}{channel.capitalize()}Release", build)
                    apk = root / f"app/build/outputs/apk/{variant}/release/app-{brand}-{channel}-release-unsigned.apk"
                    apk.parent.mkdir(parents=True)
                    apk.write_text(variant)
                    expected[f"{prefix}-v1-{channel}-unsigned.apk"] = variant

            env = dict(os.environ, TAG="v1")
            subprocess.run(
                ["bash", "-euo", "pipefail", "-c", workflow_step("Stage unsigned artifacts, checksums, and Play metadata")],
                cwd=root, env=env, check=True,
            )
            dist = root / "unsigned-dist"
            staged = {p.name: p.read_text() for p in dist.iterdir() if p.name != "UNSIGNED_SHA256SUMS.txt"}
            self.assertEqual(staged, expected)
            subprocess.run(["sha256sum", "-c", "UNSIGNED_SHA256SUMS.txt"], cwd=dist, check=True)
            self.assertEqual((root / "play-meta/mapping.txt").read_text(), "map")


class PublicationTest(unittest.TestCase):
    def run_publication(self, *, tag_create_status=201, upload_exit=0):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            dist = work / "release-dist"
            dist.mkdir()
            expected_assets = [
                "krotri-auth-v0.6.2.1-github.apk",
                "krotri-auth-v0.6.2.1-fdroid.apk",
                "kyauth-v0.6.2.1-github.apk",
                "kyauth-v0.6.2.1-fdroid.apk",
                "SHA256SUMS",
                "kyauth-v0.6.2.1.intoto.jsonl",
            ]
            assets_json = []
            for name in expected_assets:
                data = f"fixture-{name}".encode()
                (dist / name).write_bytes(data)
                assets_json.append({
                    "name": name,
                    "state": "uploaded",
                    "size": len(data),
                    "digest": f"sha256:{hashlib.sha256(data).hexdigest()}",
                })
            (work / "assets.json").write_text(json.dumps(assets_json))

            sha = "b" * 40
            curl_bin = work / "curl"
            curl_bin.write_text("""#!/usr/bin/env python3
import os, sys
out_path = None
for i, a in enumerate(sys.argv):
    if a == "-o" and i + 1 < len(sys.argv):
        out_path = sys.argv[i + 1]
if out_path:
    with open(out_path, "w") as f:
        f.write('{"ref":"refs/tags/v0.6.2.1"}')
sys.stdout.write(os.environ["TAG_CREATE_STATUS"])
""")
            curl_bin.chmod(0o700)

            gh_bin = work / "gh"
            gh_bin.write_text("""#!/usr/bin/env python3
import json, os, sys
with open(os.environ["CALLS"], "a") as out:
    out.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]
if args[0] == "api":
    if "-X" in args and "PATCH" in args:
        sys.exit(0)
    url = args[1]
    if "/compare/" in url:
        print("identical")
        sys.exit(0)
    if "/git/ref/tags/" in url:
        print("commit" if ".object.type" in args else os.environ["GITHUB_SHA"])
        sys.exit(0)
    if "/releases/99" in url:
        assets = json.loads(open(os.environ["ASSETS_JSON"]).read())
        print(json.dumps({"id": 99, "draft": True, "tag_name": os.environ["TAG"], "assets": assets}))
        sys.exit(0)
if args[:2] == ["release", "create"]:
    sys.exit(0)
if args[:2] == ["release", "view"]:
    print("99")
    sys.exit(0)
if args[:2] == ["release", "upload"]:
    sys.exit(int(os.environ["UPLOAD_EXIT"]))
sys.exit(3)
""")
            gh_bin.chmod(0o700)

            env = dict(
                os.environ,
                PATH=str(work) + os.pathsep + os.environ["PATH"],
                CALLS=str(work / "calls"),
                ASSETS_JSON=str(work / "assets.json"),
                TAG_CREATE_STATUS=str(tag_create_status),
                UPLOAD_EXIT=str(upload_exit),
                TAG="v0.6.2.1",
                REPO="Busnes-app/fixture",
                GITHUB_SHA=sha,
                EXPECTED_CERT_SHA256="0" * 64,
                GH_TOKEN="fake",
                RUNNER_TEMP=str(work),
            )
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", workflow_step("Create tag, stage draft release, verify asset digests, and publish")],
                cwd=work, env=env, capture_output=True, text=True,
            )
            calls_file = work / "calls"
            calls = [json.loads(ln) for ln in calls_file.read_text().splitlines()] if calls_file.exists() else []
            return result, calls

    def test_stages_verifies_and_publishes_all_six_assets(self):
        result, calls = self.run_publication()
        self.assertEqual(result.returncode, 0, result.stderr)
        create_call = next(c for c in calls if c[:2] == ["release", "create"])
        self.assertIn("--verify-tag", create_call)
        self.assertIn("--draft", create_call)
        upload_call = next(c for c in calls if c[:2] == ["release", "upload"])
        self.assertNotIn("--clobber", upload_call)
        self.assertTrue(any("PATCH" in c and "draft=false" in c for c in calls))

    def test_refuses_when_tag_already_exists(self):
        result, calls = self.run_publication(tag_create_status=422)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(c[:2] == ["release", "create"] for c in calls))

    def test_upload_failure_never_publishes_draft(self):
        result, calls = self.run_publication(upload_exit=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any("PATCH" in c for c in calls))


if __name__ == "__main__":
    unittest.main()
