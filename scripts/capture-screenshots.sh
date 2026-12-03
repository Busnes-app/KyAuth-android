#!/usr/bin/env bash
# Capture per-brand store screenshots from the app's offline demo mode on a running emulator.
# Usage: scripts/capture-screenshots.sh <emulator-serial> <Play|Github|Fdroid> [output-dir]
# Note: Demo mode ticks TOTP countdowns every 1 s, which prevents `uiautomator dump` from reaching
# idle once demo mode starts. Use `uiautomator dump` only on the static enrollment screen, and use
# direct `screencap` / screen-relative coordinates once demo mode is active.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
serial=${1:-${ANDROID_SERIAL:-}}
channel=${2:-Play}
case $serial in emulator-*) ;; *) echo 'Name one disposable emulator (emulator-NNNN).' >&2; exit 1 ;; esac
case $channel in
    Play)          brand=krotri; brand_file="$ROOT/app/brand-build-krotri.json" ;;
    Github|Fdroid) brand=ky;     brand_file="$ROOT/app/brand-build.json" ;;
    *) echo 'Channel must be Play, Github or Fdroid.' >&2; exit 1 ;;
esac
out=${3:-"$ROOT/build/screenshots/$brand"}
pkg="org.kysecurity.authenticator"
apk="$ROOT/app/build/outputs/apk/${channel,,}/debug/app-${channel,,}-debug.apk"
[ -f "$apk" ] || { echo "Debug APK not found: $apk" >&2; exit 1; }

operator_line=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["strings"]["operatorLine"])' "$brand_file")
mkdir -p "$out"

adb_s() { adb -s "$serial" "$@"; }

cleanup() {
    adb_s shell cmd uimode night no >/dev/null 2>&1 || true
    adb_s shell am broadcast -a com.android.systemui.demo -e command exit >/dev/null 2>&1 || true
    adb_s shell pm clear "$pkg" >/dev/null 2>&1 || true
}
trap cleanup EXIT

dump_xml() {
    adb_s shell uiautomator dump /sdcard/window_dump.xml >/dev/null 2>&1 || true
    adb_s exec-out cat /sdcard/window_dump.xml 2>/dev/null || true
}

wait_for_text() {
    local needle=$1
    local attempts=${2:-25}
    for _ in $(seq "$attempts"); do
        if dump_xml | grep -Fq "$needle"; then
            return 0
        fi
        sleep 1
    done
    echo "Timed out waiting for text: $needle" >&2
    return 1
}

tap_text() {
    local needle=$1
    local coords=""
    for _ in $(seq 20); do
        coords=$(dump_xml | python3 -I -c '
import re, sys, xml.etree.ElementTree as ET
needle = sys.argv[1]
raw = sys.stdin.read()
start = raw.find("<?xml")
if start == -1:
    sys.exit(0)
try:
    root = ET.fromstring(raw[start:])
except ET.ParseError:
    sys.exit(0)
for node in root.iter("node"):
    text = node.attrib.get("text", "")
    desc = node.attrib.get("content-desc", "")
    if needle in text or needle in desc:
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.attrib.get("bounds", ""))
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            print((x1 + x2) // 2, (y1 + y2) // 2)
            sys.exit(0)
' "$needle")
        if [ -n "$coords" ]; then
            # shellcheck disable=SC2086 # two integers
            adb_s shell input tap $coords
            return 0
        fi
        sleep 1
    done
    echo "Could not find UI node matching: $needle" >&2
    return 1
}

screencap_to() {
    local name=$1
    adb_s exec-out screencap -p > "$out/$name.png"
    [ -s "$out/$name.png" ] || { echo "Empty screenshot: $out/$name.png" >&2; exit 1; }
}

read -r screen_w screen_h < <(adb_s shell wm size | awk '/Physical size:/ {split($3, a, "x"); print a[1], a[2]; exit}')
settings_x=$((screen_w * 5 / 6))
settings_y=$((screen_h - 140))

adb_s shell settings put global window_animation_scale 0
adb_s shell settings put global transition_animation_scale 0
adb_s shell settings put global animator_duration_scale 0
adb_s shell settings put global sysui_demo_allowed 1
for cmd in "enter" "clock -e hhmm 1200" "notifications -e visible false" \
    "battery -e level 100 -e plugged false" "network -e wifi show -e level 4 -e mobile hide"; do
    # shellcheck disable=SC2086 # command plus its extras
    adb_s shell am broadcast -a com.android.systemui.demo -e command $cmd >/dev/null
done

adb_s install -r "$apk" >/dev/null

# Light mode screenshots (default brand theme: Heather Light on Play, Busnes Light on Ky)
adb_s shell cmd uimode night no
adb_s shell pm clear "$pkg" >/dev/null
adb_s shell am start -W -n "$pkg/.MainActivity" >/dev/null
wait_for_text "$operator_line" 30
sleep 1
screencap_to "01-pair-light"

tap_text "Try demo"
sleep 1
screencap_to "02-codes-light"

# Demo sign-in request fires ~3 s after entering demo mode.
sleep 3
screencap_to "03-sign-in-request-light"

# Tap the rightmost Settings destination in the 3-item bottom navigation bar.
adb_s shell input tap "$settings_x" "$settings_y"
sleep 1
screencap_to "04-settings-light"

# Dark mode screenshots (Heather Dark on Play, Busnes Dark on Ky)
adb_s shell cmd uimode night yes
adb_s shell pm clear "$pkg" >/dev/null
adb_s shell am start -W -n "$pkg/.MainActivity" >/dev/null
wait_for_text "$operator_line" 30
sleep 1
screencap_to "05-pair-dark"

tap_text "Try demo"
sleep 1
screencap_to "06-codes-dark"

ls -1 "$out"
