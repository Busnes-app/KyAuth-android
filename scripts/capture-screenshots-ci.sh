#!/usr/bin/env bash
# CI only: runs capture-screenshots.sh, and once more only if the connection to the emulator was lost.
# Every other failure fails at once: a wrong screen, a screen that stays black and a crash of the app are never repeated.
# The device tests are a step of their own and are never repeated either.
# Usage: scripts/capture-screenshots-ci.sh <emulator-serial> <variant>
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
serial=${1:?emulator serial} variant=${2:?variant}
limit=${CAPTURE_LIMIT:-300} adb_wait=${ADB_WAIT:-45} boot_wait=${BOOT_WAIT:-240}
errors=$(mktemp)
trap 'rm -f "$errors"' EXIT

# adb numbers its connections, so another number means that the first one was lost.
connection() { timeout 15 adb devices -l 2>/dev/null | sed -n "s/^$serial .*transport_id:\([0-9]*\).*/\1/p"; }
answers() { [ "$(timeout 15 adb -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; }
wait_until_it_answers() {
    local end=$((SECONDS + $1))
    until answers; do [ "$SECONDS" -lt "$end" ] || return 1; sleep 1; done
}

before=$(connection)
# From here on, the crash log holds only crashes during the screenshots.
timeout 15 adb -s "$serial" logcat -b crash -c
capture() {
    local status=0
    # A frozen emulator never answers adb, so the capture gets a time limit.
    # After the limit it still needs time to store the device log.
    timeout --kill-after=45 "$limit" "$here/capture-screenshots.sh" "$serial" "$variant" 2>"$errors" || status=$?
    cat "$errors" >&2
    return "$status"
}

# Why the failed capture counts as a lost connection; empty if it does not.
lost() {
    local after
    grep -Eom1 "(adb|error): (device offline|device '$serial' not found|no devices/emulators found)" "$errors" && return
    answers || { echo "$serial no longer answers"; return; }
    after=$(connection)
    [ -z "$before" ] || [ "$before" = "$after" ] || echo "adb connection $before was replaced by ${after:-none}"
}

# Why the capture is not repeated although the emulator is back; empty if nothing speaks against it.
crashed() {
    local log
    log=$(timeout 15 adb -s "$serial" logcat -d -b crash 2>&1) || { echo "the crash log can't be read"; return; }
    ! grep -Fq org.kysecurity.authenticator <<<"$log" || echo "the app crashed"
}

restart_emulator() {
    timeout 15 adb -s "$serial" emu kill >/dev/null 2>&1
    pkill -9 -f "qemu-system.* -port ${serial#emulator-} "
    sleep 2
    # The same emulator as in android.yml, but with a clean disk: this one was killed while it wrote.
    nohup "$ANDROID_HOME/emulator/emulator" -port "${serial#emulator-}" -avd test -no-window -gpu swiftshader_indirect \
        -no-snapshot -noaudio -no-boot-anim -wipe-data </dev/null >"${RUNNER_TEMP:-/tmp}/emulator-restart.log" 2>&1 &
    wait_until_it_answers "$boot_wait" || return 1
    # As at the start of the device job.
    for setup in "settings put system screen_off_timeout 2147483647" "svc power stayon true" "input keyevent KEYCODE_WAKEUP" \
        "wm dismiss-keyguard" "settings put global hide_error_dialogs 1" "am force-stop com.google.android.apps.nexuslauncher"; do
        # shellcheck disable=SC2086 # a command and its arguments
        timeout 30 adb -s "$serial" shell $setup || return 1
    done
}

capture && exit 0
status=$?
if [ "$status" -eq 3 ]; then
    echo "The emulator answered, but the screen was wrong, so the screenshots are not repeated." >&2
    exit 3
fi
reason=$(lost)
if [ -z "$reason" ]; then
    echo "The screenshots failed and the emulator is still connected, so they are not repeated." >&2
    exit "$status"
fi
echo "The emulator was lost while the screenshots were taken ($reason)."
timeout 15 adb kill-server
timeout 15 adb start-server
if wait_until_it_answers "$adb_wait"; then
    against=$(crashed)
    if [ -n "$against" ]; then
        echo "The emulator is back, but $against, so the screenshots are not repeated." >&2
        exit "$status"
    fi
fi
# Also when it answers again: an emulator that was lost once can be lost again seconds later.
echo "Restarting the emulator."
restart_emulator || { echo "The emulator did not come back." >&2; cat "${RUNNER_TEMP:-/tmp}/emulator-restart.log" >&2; exit 1; }
echo "::warning title=Screenshots repeated::The emulator was lost while the screenshots were taken ($reason). Repeating only that step, once."
capture
status=$?
echo "The repeated screenshots ended with exit code $status."
exit "$status"
