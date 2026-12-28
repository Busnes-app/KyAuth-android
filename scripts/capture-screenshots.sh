#!/usr/bin/env bash
# Capture per-brand screen gallery from the app's offline demo mode on a running emulator.
# Usage: scripts/capture-screenshots.sh <emulator-serial> <KrotriPlay|KrotriGithub|KrotriFdroid|KyGithub|KyFdroid> [output-dir]
# Note: Demo mode ticks TOTP countdowns every 1 s on the Vault tab, which prevents `uiautomator dump`
# from reaching idle while Vault is open. Use `uiautomator dump` on static screens (Enrollment,
# Manual dialog, Settings, Theme picker, About, Lock) and a computed tap to jump from Vault to Settings.
# Exit code 3: the emulator answered, but the screen was wrong. A lost connection ends with adb's own error instead.
# After a failure the last picture, the device log and the window state are in <output-dir>-failed/<time>/.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
serial=${1:-${ANDROID_SERIAL:-}}
variant=${2:-KrotriPlay}
case $serial in emulator-*) ;; *) echo 'Name one disposable emulator (emulator-NNNN).' >&2; exit 1 ;; esac
case $variant in
    KrotriPlay)   brand=krotri; channel=play;   brand_file="$ROOT/app/brand-build-krotri.json"; expected_theme="Heather" ;;
    KrotriGithub) brand=krotri; channel=github; brand_file="$ROOT/app/brand-build-krotri.json"; expected_theme="Heather" ;;
    KrotriFdroid) brand=krotri; channel=fdroid; brand_file="$ROOT/app/brand-build-krotri.json"; expected_theme="Heather" ;;
    KyGithub)     brand=ky;     channel=github; brand_file="$ROOT/app/brand-build.json";        expected_theme="Busnes" ;;
    KyFdroid)     brand=ky;     channel=fdroid; brand_file="$ROOT/app/brand-build.json";        expected_theme="Busnes" ;;
    *) echo 'Variant must be KrotriPlay, KrotriGithub, KrotriFdroid, KyGithub or KyFdroid.' >&2; exit 1 ;;
esac
flavor=$(tr "[:upper:]" "[:lower:]" <<<"${variant:0:1}")${variant:1}
out=${3:-"$ROOT/build/screenshots/$brand"}
pkg="org.kysecurity.authenticator"
apk="$ROOT/app/build/outputs/apk/$flavor/debug/app-$brand-$channel-debug.apk"
[ -f "$apk" ] || { echo "Debug APK not found: $apk" >&2; exit 1; }

operator_line=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["strings"]["operatorLine"])' "$brand_file")
app_brand=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["products"]["kyauth"]["native"]["name"])' "$brand_file")
rm -rf "$out"
mkdir -p "$out"

adb_s() { adb -s "$serial" "$@"; }

raw=$(mktemp)

store_failure() {
    local dir
    dir="$out-failed/$(date -u +%H%M%S)"
    mkdir -p "$dir"
    # A frozen emulator answers nothing, so the first call that fails ends this.
    timeout 20 adb -s "$serial" logcat -d >"$dir/logcat.txt" 2>&1 || return
    timeout 10 adb -s "$serial" exec-out screencap -p >"$dir/last-screen.png" || return
    timeout 10 adb -s "$serial" shell "dumpsys window; dumpsys SurfaceFlinger" >"$dir/windows.txt" 2>&1 || return
    echo "Last picture, device log and window state: $dir" >&2
}

cleanup() {
    local status=$?
    rm -f "$raw"
    [ "$status" -eq 0 ] || store_failure || true
    adb_s shell wm size reset >/dev/null 2>&1 || true
    adb_s shell wm density reset >/dev/null 2>&1 || true
    adb_s shell cmd uimode night no >/dev/null 2>&1 || true
    adb_s shell am broadcast -a com.android.systemui.demo -e command exit >/dev/null 2>&1 || true
    adb_s shell pm clear "$pkg" >/dev/null 2>&1 || true
}
trap cleanup EXIT
# The time limit of CI: without an exit code, cleanup would take this for a success.
trap 'exit 143' TERM

LAST_XML=""

dump_xml() {
    adb_s shell uiautomator dump /sdcard/window_dump.xml >/dev/null 2>&1 || true
    # exec-out fails only if adb itself does; without a connection, waiting for a text is pointless.
    LAST_XML=$(adb_s exec-out cat /sdcard/window_dump.xml) || exit
}

wait_for_text() {
    local needle=$1
    local attempts=${2:-25}
    for _ in $(seq "$attempts"); do
        dump_xml
        if grep -Fq "$needle" <<<"$LAST_XML"; then
            return 0
        fi
        sleep 0.4
    done
    echo "Timed out waiting for text: $needle" >&2
    return 3
}

assert_absent_text() {
    local needle=$1
    if [ -z "$LAST_XML" ]; then
        dump_xml
    fi
    if grep -Fq "$needle" <<<"$LAST_XML"; then
        echo "Unexpected text present on screen: $needle" >&2
        return 3
    fi
}

find_node_coords() {
    local needle=$1
    python3 -I -c '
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
exact = None
partial = None
for node in root.iter("node"):
    text = node.attrib.get("text", "")
    desc = node.attrib.get("content-desc", "")
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.attrib.get("bounds", ""))
    if not m:
        continue
    x1, y1, x2, y2 = map(int, m.groups())
    xy = ((x1 + x2) // 2, (y1 + y2) // 2)
    if text == needle or desc == needle:
        exact = xy
        break
    if (needle in text or needle in desc) and partial is None:
        partial = xy
hit = exact or partial
if hit:
    print(hit[0], hit[1])
' "$needle" <<<"$LAST_XML"
}

tap_text() {
    local needle=$1
    local coords=""
    if [ -n "$LAST_XML" ]; then
        coords=$(find_node_coords "$needle")
        if [ -n "$coords" ]; then
            LAST_XML=""
            # shellcheck disable=SC2086 # two integers
            adb_s shell input tap $coords
            return 0
        fi
    fi
    for _ in $(seq 20); do
        dump_xml
        coords=$(find_node_coords "$needle")
        if [ -n "$coords" ]; then
            LAST_XML=""
            # shellcheck disable=SC2086 # two integers
            adb_s shell input tap $coords
            return 0
        fi
        sleep 0.4
    done
    echo "Could not find UI node matching: $needle" >&2
    return 3
}

# At most once in the whole capture, so an app that really stays black still fails.
started_again=""

# Seen on emulators: the end of the splash screen leaves the app's window at alpha 0, where it takes no taps either.
left_transparent() {
    local layers
    layers=$(adb_s shell dumpsys SurfaceFlinger) || return 1
    grep -A1 -E "Layer \[[0-9]+\] $pkg/$pkg\.MainActivity#" <<<"$layers" | grep -F "invisible reason=alpha = 0" >/dev/null
}

# uiautomator finds the texts of a window before it is on the screen, and until then the picture is black.
# No theme has a pure black background, so at most a few pixels of a drawn screen are pure black.
# $2: a command that starts the app again on the same screen, for a window Android left transparent.
wait_until_drawn() {
    local end=$((SECONDS + ${DRAW_LIMIT:-30}))
    while :; do
        adb_s exec-out screencap >"$raw"
        # Raw format: a header that starts with width and height, then 4 bytes per pixel.
        if python3 -I -c '
import struct, sys
data = open(sys.argv[1], "rb").read()
if len(data) < 16:
    sys.exit(1)
width, height = struct.unpack("<II", data[:8])
count = width * height
if not count or len(data) < 12 + count * 4:
    sys.exit(1)
pixels = memoryview(data)[-count * 4:]
sample = range(0, count, max(1, count // 20011))
black = sum(pixels[i * 4:i * 4 + 3] == b"\0\0\0" for i in sample)
sys.exit(black * 2 > len(sample))
' "$raw"; then
            return 0
        fi
        if [ "$SECONDS" -ge "$end" ]; then
            if [ -z "${2:-}" ] || [ -n "$started_again" ] || ! left_transparent; then break; fi
            started_again=1
            echo "::warning title=App started again::The app had drawn, but Android left its window transparent after the splash screen. Starting it again, once: $1"
            "$2"
            end=$((SECONDS + ${DRAW_LIMIT:-30}))
        fi
        sleep 0.5
    done
    echo "The screen stayed black: $1" >&2
    return 3
}

screencap_to() {
    local dir=$1
    local name=$2
    wait_until_drawn "$dir/$name.png" "${3:-}"
    adb_s exec-out screencap -p > "$dir/$name.png"
    [ -s "$dir/$name.png" ] || { echo "Empty screenshot: $dir/$name.png" >&2; exit 3; }
}

current_geometry() {
    local size_out dens_out size dens
    size_out=$(adb_s shell wm size | tr -d '\r')
    size=$(awk '/Override size:/ {s=$3} /Physical size:/ {p=$3} END {print (s ? s : p)}' <<<"$size_out")
    dens_out=$(adb_s shell wm density | tr -d '\r')
    dens=$(awk '/Override density:/ {d=$3} /Physical density:/ {p=$3} END {print (d ? d : p)}' <<<"$dens_out")
    echo "${size%x*} ${size#*x} $dens"
}

settings_tap_coords() {
    local w=$1 h=$2 dpi=$3
    python3 -I -c '
import sys
w, h, dpi = map(int, sys.argv[1:4])
width_dp = w * 160 // dpi
if width_dp >= 840:
    edge_px = 40 * dpi // 160
    nav_w_dp = min(620, width_dp - 80)
    nav_w_px = nav_w_dp * dpi // 160
    nav_left = w - edge_px - nav_w_px
elif width_dp >= 600:
    nav_w_dp = min(620, width_dp - 56)
    nav_w_px = nav_w_dp * dpi // 160
    nav_left = (w - nav_w_px) // 2
else:
    edge_px = 20 * dpi // 160
    nav_w_px = w - 2 * edge_px
    nav_left = edge_px
settings_x = nav_left + (nav_w_px * 5) // 6
# Cover gesture nav (~74dp), 3-button nav (~96dp), and compact nav (~56dp)
y1 = h - (74 * dpi // 160)
y2 = h - (96 * dpi // 160)
y3 = h - (56 * dpi // 160)
print(settings_x, y1, y2, y3)
' "$w" "$h" "$dpi"
}

hide_keyboard() {
    if adb_s shell dumpsys window windows | tr -d '\r' | grep -A 20 'InputMethod}' | grep -E 'mViewVisibility=0x0|mHasSurface=true' >/dev/null \
        || adb_s shell dumpsys input_method | tr -d '\r' | grep -E 'mInputShown=true|mWindowVisible=true|mDecorViewVisible=true' >/dev/null; then
        adb_s shell input keyevent KEYCODE_BACK
        sleep 1
    fi
}

open_settings_from_vault() {
    local w h dpi sx y1 y2 y3
    read -r w h dpi < <(current_geometry)
    read -r sx y1 y2 y3 < <(settings_tap_coords "$w" "$h" "$dpi")
    for y in "$y1" "$y2" "$y3"; do
        hide_keyboard
        adb_s shell input tap "$sx" "$y"
        if wait_for_text "Appearance" 6; then
            return 0
        fi
    done
    echo "Could not open Settings tab from Vault (geometry ${w}x${h}@${dpi})" >&2
    return 3
}

# Starts the app as after an installation.
open_signin() {
    LAST_XML=""
    adb_s shell pm clear "$pkg" >/dev/null
    adb_s shell am start -W -n "$pkg/.MainActivity" >/dev/null
    wait_for_text "$operator_line" 30
    if [ "$brand" = "krotri" ]; then
        grep -Fq "EULA" <<<"$LAST_XML" || wait_for_text "EULA" 10
        grep -Fq "Privacy Policy" <<<"$LAST_XML" || wait_for_text "Privacy Policy" 10
    fi
}

capture_profile() {
    local form=$1
    local night=$2
    local profile="${form}-${night}"
    local dir="$out/$profile"
    mkdir -p "$dir"

    if [ "$form" = "tablet" ]; then
        adb_s shell wm size 2560x1600
        adb_s shell wm density 320
    else
        # Play takes phone pictures of 1080x1920, but none that is more than twice as tall as wide.
        adb_s shell wm size 1080x1920
        adb_s shell wm density 420
    fi
    if [ "$night" = "dark" ]; then
        adb_s shell cmd uimode night yes
    else
        adb_s shell cmd uimode night no
    fi
    sleep 0.3

    open_signin
    screencap_to "$dir" "01-signin" open_signin

    # Manual pairing dialog (no Server URL on Krotri)
    tap_text "Enter code manually"
    wait_for_text "Pairing Token or PIN" 15
    if [ "$brand" = "krotri" ]; then
        assert_absent_text "Server URL"
    fi
    screencap_to "$dir" "02-manual-code"
    LAST_XML=""
    adb_s shell input keyevent KEYCODE_BACK
    wait_for_text "Try demo" 15

    # Demo mode: Vault + simulated Push MFA sign-in request
    tap_text "Try demo"
    sleep 0.6
    screencap_to "$dir" "03-vault"

    # Demo sign-in request fires 3–4 s after entering demo mode; wait for it to render, then
    # dismiss the auto-shown keypad so both the full request card and bottom nav stay visible.
    sleep 4
    hide_keyboard
    screencap_to "$dir" "04-signin-request"

    # Settings tab + Theme picker + About dialog + Lock screen
    open_settings_from_vault
    screencap_to "$dir" "05-settings"

    tap_text "Theme"
    wait_for_text "$expected_theme" 15
    screencap_to "$dir" "06-theme-picker"
    LAST_XML=""
    adb_s shell input keyevent KEYCODE_BACK
    wait_for_text "Appearance" 15

    if ! tap_text "About $app_brand"; then
        local w h _dpi
        read -r w h _dpi < <(current_geometry)
        LAST_XML=""
        adb_s shell input swipe $((w / 2)) $((h * 3 / 4)) $((w / 2)) $((h / 4)) 250
        sleep 0.3
        tap_text "About $app_brand"
    fi
    wait_for_text "MIT" 15
    screencap_to "$dir" "07-about"
    LAST_XML=""
    adb_s shell input keyevent KEYCODE_BACK
    # Not "Appearance": reaching the About button may have scrolled that off the screen.
    wait_for_text "About $app_brand" 15

    tap_text "Lock"
    wait_for_text "Unlock" 15
    screencap_to "$dir" "08-lock"
}

# Room for the whole capture in the device log.
adb_s logcat -G 8M || true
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

profiles=(phone-light phone-dark tablet-light tablet-dark)

for p in "${profiles[@]}"; do
    capture_profile "${p%-*}" "${p#*-}"
done

python3 -I - "$out" "$app_brand" "${profiles[@]}" <<'PY'
import html, os, sys

out_dir = sys.argv[1]
app_brand = sys.argv[2]
profiles = sys.argv[3:]
screens = [
    ("01-signin", "Sign-in & legal footer"),
    ("02-manual-code", "Enter code manually"),
    ("03-vault", "Vault (Try demo)"),
    ("04-signin-request", "Sign-in request card"),
    ("05-settings", "Settings"),
    ("06-theme-picker", "Theme picker"),
    ("07-about", "About"),
    ("08-lock", "Lock screen"),
]

rows_html = []
md_lines = [
    f"### {app_brand} screen gallery",
    "",
    "| Screen | " + " | ".join(profiles) + " |",
    "| --- | " + " | ".join(["---"] * len(profiles)) + " |",
]

for slug, label in screens:
    cells = []
    md_cells = []
    for prof in profiles:
        rel = f"{prof}/{slug}.png"
        full = os.path.join(out_dir, rel)
        if not os.path.isfile(full) or os.path.getsize(full) == 0:
            raise SystemExit(f"Missing screenshot: {full}")
        cells.append(
            f'<td><a href="{html.escape(rel)}"><img src="{html.escape(rel)}" alt="{html.escape(label)} ({html.escape(prof)})" loading="lazy"></a></td>'
        )
        md_cells.append(f"`{rel}`")
    rows_html.append(f"<tr><th>{html.escape(label)}</th>" + "".join(cells) + "</tr>")
    md_lines.append(f"| {label} | " + " | ".join(md_cells) + " |")

header_cells = "".join(f"<th>{html.escape(p)}</th>" for p in profiles)
page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(app_brand)} Screen Gallery</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; background: #141418; color: #f4f4f6; }}
  h1 {{ font-size: 22px; margin-bottom: 16px; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ border: 1px solid #2e2e38; padding: 10px; vertical-align: top; text-align: left; }}
  th {{ background: #1e1e26; }}
  img {{ max-width: 280px; max-height: 460px; height: auto; display: block; border-radius: 8px; }}
</style>
</head>
<body>
<h1>{html.escape(app_brand)} Screen Gallery</h1>
<table>
<thead><tr><th>Screen</th>{header_cells}</tr></thead>
<tbody>
{"".join(rows_html)}
</tbody>
</table>
</body>
</html>
"""

with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as f:
    f.write(page)
with open(os.path.join(out_dir, "gallery-summary.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(md_lines) + "\n")
PY

find "$out" -maxdepth 2 \( -name '*.png' -o -name 'index.html' \) | sort
