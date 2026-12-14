"""Validate both store listings and print the Krotri Play notes path for staging."""
from pathlib import Path
import re
import sys


def release_notes(root):
    gradle = (root / "app/build.gradle.kts").read_text(encoding="utf-8")
    codes = re.findall(r"^\s*versionCode = (\d+)\s*$", gradle, re.MULTILINE)
    if len(codes) != 1:
        raise ValueError("Expected one Android versionCode in app/build.gradle.kts")
    filename = f"en-US/changelogs/{codes[0]}.txt"
    play = root / "store/play" / filename
    fdroid = root / "fastlane/metadata/android" / filename
    for path in (play, fdroid):
        notes = path.read_text(encoding="utf-8")
        if not notes.strip() or len(notes) > 500:
            raise ValueError(f"{path} must contain 1–500 characters of release notes")
    return play


if __name__ == "__main__":
    try:
        print(release_notes(Path(".")))
    except (OSError, ValueError) as error:
        sys.exit(str(error))
