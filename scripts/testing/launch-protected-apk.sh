#!/usr/bin/env bash
# Install one protected APK on the booted emulator, launch it, and assert
# the boot marker — shared by the API 35 and API 24 legs of the
# o1-protected-boot job (round 10 phase E added the second leg; the
# launch/poll logic below is the job's original step, factored out
# unchanged so both legs assert the same thing).
#
# Usage: launch-protected-apk.sh <protected-apk> <runtime-dir> <out-dir> [expectation]
#   <protected-apk>  the signed APK `protect` published
#   <runtime-dir>    the fixture dir holding signer.sha256 (e.g.
#                    build/o1-runtime or build/o1-runtime-24)
#   <out-dir>        where sign-verify.txt, launchable-activity.txt and
#                    logcat.txt are written (e.g. build/o1-protected)
#   [expectation]    `boot` (default): the APK must reach
#                    NEXORA_RUNTIME_OK and log the first-boot rewrap
#                    marker (round 10 phase B). `fail-closed`: the
#                    APK must refuse the boot with
#                    NEXORA_REWRAP_HARDWARE_REQUIRED and never reach
#                    NEXORA_RUNTIME_OK (the Hardened leg on an
#                    emulator whose Keystore is software-backed).
#
# Requires SDK_ROOT and BUILD_TOOLS in the environment (set by the job).
set -euo pipefail
apk="$1"
runtime_dir="$2"
out_dir="$3"
expectation="${4:-boot}"
case "$expectation" in
  boot|fail-closed) ;;
  *)
    echo "unknown expectation '$expectation' (want boot or fail-closed)" >&2
    exit 1
    ;;
esac
ADB="$SDK_ROOT/platform-tools/adb"
mkdir -p "$out_dir"
# Round 11 Paso 0: a bare `tail -n 80` of the log hid the cause —
# the provider crash sat ~370 lines above the tail, in telephony
# noise. Print the guard/runtime markers and the runtime crash
# block first (up to 120 lines), then the tail as a fallback.
# Test-only observability; never production logic.
dump_failure_logcat() {
  grep -E 'NEXORA_GUARD_|NEXORA_RUNTIME_|FATAL EXCEPTION|AndroidRuntime|VerifyError|SecurityException' "$out_dir/logcat.txt" | head -n 120 >&2 || true
  echo '--- last 40 lines of logcat ---' >&2
  tail -n 40 "$out_dir/logcat.txt" >&2
  return 0
}
# `protect` already aligned and signed the APK in the previous step
# (F.19: signing must happen inside protect, before the guard is
# sealed — a post-hoc sign would bind nothing and the guard would
# reject the APK on the device). Verify here, independently, that the
# artifact about to be installed is the signed one protect published,
# and that its signer is the pinned ephemeral test certificate
# ($runtime_dir/signer.sha256). The verify floor is 24, the same floor
# protect signed at: at 28 apksigner never reports v2 as verified (see
# the protect step comment).
"$BUILD_TOOLS/apksigner" verify --min-sdk-version 24 --print-certs \
  "$apk" > "$out_dir/sign-verify.txt"
grep -q "$(cat "$runtime_dir/signer.sha256")" "$out_dir/sign-verify.txt"
"$BUILD_TOOLS/zipalign" -c -P 16 4 "$apk"
"$ADB" uninstall dev.nexora.runtime || true
"$ADB" install "$apk"
"$ADB" logcat -c
# The protector renames the launcher Activity and relinks the manifest
# to the renamed name (dex-transform + the O.1.3 compiled-manifest
# relink; crates/shield-core/tests/profile_e2e.rs asserts the protected
# manifest names the CURRENT name, never the original). The pre-rename
# name .MainActivity therefore no longer exists in the protected APK
# (Phase O run 47456015057: "Activity class
# {dev.nexora.runtime/dev.nexora.runtime.MainActivity} does not
# exist"), and the name is re-randomized on every run, so it cannot be
# hard-coded. Resolve the launchable activity from the signed APK that
# was just installed instead.
LAUNCHABLE="$("$BUILD_TOOLS/aapt2" dump badging "$apk" | awk -F"'" '/^launchable-activity: name=/{print $2; exit}')"
[ -n "$LAUNCHABLE" ] || { echo 'protected APK declares no launchable activity' >&2; exit 1; }
[ "$LAUNCHABLE" != 'dev.nexora.runtime.MainActivity' ] || { echo 'protected APK still names the original MainActivity; rename did not run' >&2; exit 1; }
echo "Protected launchable activity: $LAUNCHABLE"
echo "$LAUNCHABLE" > "$out_dir/launchable-activity.txt"
"$ADB" shell am start -n "dev.nexora.runtime/$LAUNCHABLE"
# Capture the protected app's PID while it is alive: the final
# loader/linker check must only look at this process's lines.
# The device logcat also carries background crashes from system
# processes — Phase O runs 47825383351 and 47875610203 both failed
# the API 24 leg because the emulator's Chrome/WebView crashes with
# ClassNotFoundException: android.webkit.TracingController (a class
# that does not exist before API 28) and the unscoped grep matched
# it. An unscoped grep fails the job for a crash that is not the
# protected app's.
APP_PID=""
for _ in $(seq 1 20); do
  # pidof exits 1 while the process does not exist yet; without
  # `|| true` the assignment fails the whole script under
  # `set -e -o pipefail` (Phase O run 47881453273 died 50 ms after
  # `am start` exactly this way).
  APP_PID="$("$ADB" shell pidof dev.nexora.runtime 2>/dev/null | tr -d '\r' | awk '{print $1}' || true)"
  [ -n "$APP_PID" ] && break
  sleep 0.5
done
[ -n "$APP_PID" ] || {
  if [ "$expectation" = 'fail-closed' ]; then
    # The Hardened leg refuses the boot before any packed class
    # loads, so the process is legitimately gone by the time the
    # polls run (Phase O run 47893183876: no process in 20 polls
    # over 10 s, while the Standard leg on the same run booted and
    # was captured fine). A missing PID only means the final
    # loader-error grep has nothing to scope to — with an empty
    # PID it matches nothing — and the refusal marker below is
    # this leg's real assertion.
    echo 'protected app has no process after launch (fail-closed leg: expected, the boot was refused)'
  else
    echo 'protected app has no process after launch' >&2
    exit 1
  fi
}
for _ in $(seq 1 600); do
  "$ADB" logcat -d > "$out_dir/logcat.txt" || true
  if [ "$expectation" = 'fail-closed' ]; then
    # Round 10 phase B: the Hardened leg refuses the boot before
    # any packed class loads, so NEXORA_RUNTIME_OK must NEVER
    # appear. A boot here means the emulator's Keystore actually
    # provides hardware backing — flip the leg to `boot` (see the
    # phase-o.yml comment) instead of weakening the assertion.
    if grep -q 'NEXORA_RUNTIME_OK' "$out_dir/logcat.txt"; then
      echo 'Fail-closed leg booted unexpectedly: the emulator Keystore provides hardware backing; flip the leg to boot' >&2
      dump_failure_logcat
      exit 1
    fi
    if grep -q 'NEXORA_REWRAP_HARDWARE_REQUIRED' "$out_dir/logcat.txt"; then
      echo 'Protected APK refused the boot as required: NEXORA_REWRAP_HARDWARE_REQUIRED'
      break
    fi
  elif grep -q 'NEXORA_RUNTIME_OK' "$out_dir/logcat.txt"; then
    echo 'Protected APK booted: NEXORA_RUNTIME_OK'
    break
  fi
  # Fail fast on a guard rejection: the provider
  # (dev.nexora.shield.NexoraProvider) logs NEXORA_GUARD_REJECTED
  # and rethrows before MainActivity ever runs, so the fixture's
  # NEXORA_RUNTIME_* markers never appear and waiting out the whole
  # 5-minute poll only hides the cause (Phase O run 47467665805: the
  # app died at 02:32:16, one second after launch, and the job
  # reported it only at 02:37:36 as "never reached its main screen" —
  # the old post-loop rejection checks never ran because the `|| {
  # ...; exit 1; }` block after the loop exited first). The provider
  # markers are crates/shield-core/src/runtime_provider.smali:
  # NEXORA_GUARD_REJECTED / NEXORA_GUARD_UNEXPECTED_FAILURE. The
  # NEXORA_RUNTIME_* markers are logged by the activity itself when
  # it runs and install fails there, so they are checked here too —
  # inside the loop, where they can still fail fast.
  if grep -q 'NEXORA_GUARD_REJECTED' "$out_dir/logcat.txt"; then
    echo 'Protected APK was rejected by its own guard; last logcat:' >&2
    dump_failure_logcat
    exit 1
  fi
  if grep -q 'NEXORA_GUARD_UNEXPECTED_FAILURE' "$out_dir/logcat.txt"; then
    echo 'Protected APK failed unexpectedly in its guard provider; last logcat:' >&2
    dump_failure_logcat
    exit 1
  fi
  if grep -q 'NEXORA_RUNTIME_REJECTED' "$out_dir/logcat.txt"; then
    echo 'Protected APK was rejected by its own guard' >&2
    exit 1
  fi
  if grep -q 'NEXORA_RUNTIME_UNEXPECTED_FAILURE' "$out_dir/logcat.txt"; then
    # Dump the marker lines too: the fixture logs the caught
    # exception's toString + full stack trace under the
    # NexoraRuntime tag (make-runtime-fixture.py), which is the
    # only place the throw site is named. Without this dump the
    # job log shows only the script's own message (Phase O run
    # 48239866473, B3 memfd leg).
    echo 'Protected APK failed unexpectedly at startup; last logcat:' >&2
    dump_failure_logcat
    exit 1
  fi
  sleep 0.5
done
if [ "$expectation" = 'fail-closed' ]; then
  grep -q 'NEXORA_REWRAP_HARDWARE_REQUIRED' "$out_dir/logcat.txt" || {
    echo 'Protected APK never refused the boot with NEXORA_REWRAP_HARDWARE_REQUIRED; last logcat:' >&2
    dump_failure_logcat
    exit 1
  }
  if grep -q 'NEXORA_RUNTIME_OK' "$out_dir/logcat.txt"; then
    echo 'Fail-closed leg reached NEXORA_RUNTIME_OK; the refusal did not hold' >&2
    exit 1
  fi
else
  grep -q 'NEXORA_RUNTIME_OK' "$out_dir/logcat.txt" || {
    echo 'Protected APK never reached its main screen; last logcat:' >&2
    dump_failure_logcat
    exit 1
  }
  # Round 10 phase B: a fresh install (the script uninstalls first)
  # is a first boot, so the loader must have re-sealed the packed
  # units under the Keystore key and recorded the backing it got.
  # Round 11 Paso 0, attempt 10: a first boot has a second
  # legitimate outcome. When the device has no usable keystore,
  # ensureRewrapKey returns null and the Standard profile (which
  # does not require hardware) degrades to loading with the boot
  # key — NEXORA_REWRAP_NO_KEYSTORE:loaded-with-boot-key — and
  # deliberately does NOT re-seal (there is no key to seal with)
  # and does NOT write the rewrap marker. That is the designed
  # degrade (pinned by the packer unit test), not a missing
  # rewrap: the CI emulator (aosp_atd) has no usable keystore,
  # so every run there takes the degrade path — runs
  # 47619627413, 47623163579 and 47627541220 all logged
  # NO_KEYSTORE, and 47627541220 booted to NEXORA_RUNTIME_OK
  # with the renamed Activity instantiated by the factory.
  # Forcing a FIRST_BOOT marker on the degrade path would fake a
  # re-seal that never happened. The script therefore accepts
  # either first-boot outcome on the Standard leg.
  grep -q 'NEXORA_REWRAP_FIRST_BOOT:backing=' "$out_dir/logcat.txt" || grep -q 'NEXORA_REWRAP_NO_KEYSTORE:loaded-with-boot-key' "$out_dir/logcat.txt" || {
    echo 'Protected APK booted without a first-boot rewrap marker; last logcat:' >&2
    dump_failure_logcat
    exit 1
  }
fi
# Scoped to the protected app's process (logcat threadtime field 3
# is the PID): a system-process crash in the same window must not
# fail the job (see the APP_PID note above). awk exits 0 on success
# even with no match, so the END block must set the status from
# whether a line matched — a bare `if awk 'pattern'` would be true
# on every boot.
if awk -v pid="$APP_PID" '$3 == pid && /ClassNotFoundException|VerifyError|UnsatisfiedLinkError/ { found=1 } END { exit(found ? 0 : 1) }' "$out_dir/logcat.txt"; then
  echo 'Protected APK crashed with a loader/linker error' >&2
  exit 1
fi
