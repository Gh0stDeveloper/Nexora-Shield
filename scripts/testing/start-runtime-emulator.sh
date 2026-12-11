#!/usr/bin/env bash
set -euo pipefail
runtime_sdk="${SDK_ROOT:?SDK_ROOT required}"
# Round 10 phase E: the protected-boot job boots a second emulator
# (API 24, on-disk loader leg). The image, AVD name and log are
# overridable by environment; the defaults preserve the existing
# API 35 leg exactly.
runtime_log="${NEXORA_RUNTIME_LOG:-build/o1-runtime/emulator.log}"
runtime_avd="${NEXORA_RUNTIME_AVD:-nexora_o1_runtime}"
export ANDROID_AVD_HOME="$HOME/.android/avd"
mkdir -p "$ANDROID_AVD_HOME"
runtime_manager="$runtime_sdk/cmdline-tools/latest/bin/sdkmanager"
runtime_emulator="$runtime_sdk/emulator/emulator"
runtime_adb="$runtime_sdk/platform-tools/adb"
runtime_image="${NEXORA_RUNTIME_IMAGE:-system-images;android-35;aosp_atd;x86_64}"
# Acceleration: "on" (KVM, default — behaviour unchanged) or "off"
# (software emulation / TCG, no /dev/kvm required). The CI job
# o1-protected-boot sets NEXORA_EMULATOR_ACCEL=off on runners without
# KVM (e.g. GitHub-hosted ubuntu-latest); boot then takes 8-20 min
# instead of 1-3 min, so the wait below is longer in that mode.
runtime_accel="${NEXORA_EMULATOR_ACCEL:-on}"
if [[ "$runtime_accel" == "on" ]]; then
  test -e /dev/kvm
  sudo chmod 666 /dev/kvm
  "$runtime_emulator" -accel-check
  runtime_boot_attempts=120
else
  echo 'No KVM: emulator will run with software acceleration (-accel off, TCG).' >&2
  # Emulator 37.x refuses -accel off unless the operator opts in
  # explicitly: "Software CPU emulation (-accel off) is not
  # supported. A hardware CPU accelerator is required (or set
  # ANDROID_I_WANT_MY_TCG=yes to force TCG software emulation)."
  # Without this the emulator exits immediately and every boot leg
  # fails with "no emulator detected" (Phase O run 48772687082,
  # force_tcg=true). The variable is scoped to this script: KVM
  # boots never set it.
  export ANDROID_I_WANT_MY_TCG=yes
  runtime_boot_attempts=750
fi
timeout 600 "$runtime_manager" "emulator" "$runtime_image"
echo no | "$runtime_sdk/cmdline-tools/latest/bin/avdmanager" create avd --force --name "$runtime_avd" --package "$runtime_image" --device pixel_6
nohup "$runtime_emulator" -avd "$runtime_avd" -no-window -noaudio -no-boot-anim -no-snapshot -no-metrics -gpu swiftshader_indirect -accel "$runtime_accel" -cores 2 -memory 2048 -camera-back none -camera-front none > "$runtime_log" 2>&1 &
runtime_pid=$!
for runtime_attempt in $(seq 1 "$runtime_boot_attempts"); do
  if ! kill -0 "$runtime_pid" 2>/dev/null; then
    tail -n 80 "$runtime_log" >&2
    exit 1
  fi
  runtime_boot="$("$runtime_adb" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
  if [[ "$runtime_boot" == 1 ]]; then
    echo 'Android runtime qualification device booted'
    exit 0
  fi
  sleep 2
done
echo 'Android runtime qualification requires a booted device' >&2
tail -n 80 "$runtime_log" >&2
exit 1
