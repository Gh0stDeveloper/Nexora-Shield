#!/usr/bin/env python3
"""Install and launch exact signed APKs, requiring real runtime security outcomes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

p = argparse.ArgumentParser()
p.add_argument('directory', type=Path)
p.add_argument('--adb', required=True)
args = p.parse_args()

def adb(*values, check=True):
    result=subprocess.run([args.adb, *values], capture_output=True, text=True, timeout=120)
    if check and result.returncode:
        raise SystemExit(f'ADB {values[0]} failed: {result.stderr.strip()} {result.stdout.strip()}')
    return result.stdout

def dump_failure_logcat():
    # Round 11 Paso 0: the poll loop only reported the marker
    # (UNEXPECTED_FAILURE / wrong outcome / timeout) and never the
    # device log behind it, so a provider crash was undiagnosable
    # from the job log. Dump the unfiltered tail: it carries the
    # AndroidRuntime FATAL block with the exception class, message
    # and stack. Test-only observability; never production logic.
    try:
        full = adb('logcat', '-d', check=False)
    except Exception:
        return
    lines = full.splitlines()
    print('--- device logcat (last 120 lines) ---', flush=True)
    for line in lines[-120:]:
        print(line, flush=True)

def launchable_activity(apk):
    # The protector may rename the launcher Activity and relink the
    # manifest to the renamed name (Phase F task 2 correction restored
    # component rename-with-relink; Phase O run 47975284487 failed here
    # with "Activity class {...MainActivity} does not exist" on the
    # integrated-report-only matrix, the same failure launch-protected-
    # apk.sh already documents for run 47456015057). The renamed name
    # is re-randomized per build, so resolve the launchable activity
    # from the APK being installed instead of hard-coding .MainActivity.
    # Falls back to .MainActivity when no aapt2 is available (local runs
    # without build tools keep the historical behavior).
    candidates = []
    build_tools = os.environ.get('BUILD_TOOLS')
    if build_tools:
        candidates.append(Path(build_tools) / 'aapt2')
    found = shutil.which('aapt2')
    if found:
        candidates.append(Path(found))
    sdk_root = os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT')
    if sdk_root:
        candidates.extend(sorted((Path(sdk_root) / 'build-tools').glob('*/aapt2')))
    for aapt2 in candidates:
        if not aapt2.exists():
            continue
        result = subprocess.run([str(aapt2), 'dump', 'badging', str(apk)],
                                capture_output=True, text=True, timeout=60)
        for line in result.stdout.splitlines():
            if line.startswith('launchable-activity:'):
                match = re.search(r"name='([^']+)'", line)
                if match:
                    return match.group(1)
        break
    return '.MainActivity'

root = args.directory
evidence = json.loads((root/'evidence.json').read_text())
results = {}
guarded = evidence.get('guard_selected', False)
if 'engine_report_sha256' in evidence:
    report_path=root/'engine-report.json'
    if hashlib.sha256(report_path.read_bytes()).hexdigest()!=evidence['engine_report_sha256']:raise SystemExit('Integrated engine report changed before Android execution')
    report=json.loads(report_path.read_text())
    required={'baseline','runtime','native-tampered','provider-removed'} if evidence['entrypoint']=='cli' else {'runtime'}
    if set(evidence['artifacts'])!=required or not guarded or report!=evidence['engine_report']:raise SystemExit('Incomplete integrated engine device matrix')
    if report['output_sha256']!=evidence['artifacts']['runtime'] or report['production_protected'] is not False or not evidence['retrace_final_apk_verified']:raise SystemExit('Integrated proof is not bound to final experimental APK')
if 'diversity' in evidence:
    required={'baseline','runtime','tampered','guard-signature','guard-missing','resource-tampered','encrypted-asset-tampered','dex-tampered','native-tampered','provider-removed','extra-entry','foreign-native','resigned','diversified'}
    if set(evidence['artifacts'])!=required or not guarded:raise SystemExit('Incomplete guarded diversity APK matrix')
    proof=evidence['diversity']
    if not all(proof.get(k) is True for k in ['runtime_image_reproduced','native_libraries_reproduced','rebuilt_apk_reproduced','signed_apk_reproduced','private_inputs_absent','vm_cfg_materialized','vm_opcode_map_varied','final_native_payloads_verified']):raise SystemExit('Incomplete final-payload diversity/reproduction proof')
    if proof['signed_apk_sha256']!=evidence['artifacts']['runtime'] or proof['unique_signed_apk_sha256']!=evidence['artifacts']['diversified']:raise SystemExit('Diversity proof is not bound to installed APK hashes')
adb('uninstall', 'dev.nexora.runtime', check=False)
for name, expected_hash in evidence['artifacts'].items():
    print(f'Android runtime case: {name}', flush=True)
    positive = name in ('baseline', 'runtime','diversified')
    expected = 'NEXORA_RUNTIME_OK' if positive else (
        'NEXORA_GUARD_REJECTED' if guarded and name != 'provider-removed' else 'NEXORA_RUNTIME_REJECTED')
    apk = root/f'{name}.apk'
    if hashlib.sha256(apk.read_bytes()).hexdigest() != expected_hash:
        raise SystemExit('APK changed after final verification')
    adb('shell', 'am', 'force-stop', 'dev.nexora.runtime', check=False)
    # Rejected startup can leave ActivityManager retry state. Each adversarial
    # APK gets a separate installation; upgrade behavior belongs to the O.2 matrix.
    # Frontend matrices can start with runtime directly, without a baseline case.
    if results:
        adb('uninstall', 'dev.nexora.runtime')
    install=adb('install', str(apk))
    if 'Success' not in install.splitlines():
        raise SystemExit(f'Android did not confirm installation: {name}')
    installed = adb('shell', 'pm', 'path', 'dev.nexora.runtime').strip()
    if not installed.startswith('package:') or '\n' in installed:
        raise SystemExit('Unexpected installed APK identity')
    pulled = root/f'{name}-installed.apk'
    adb('pull', installed.removeprefix('package:'), str(pulled))
    if adb('shell','pm','path','dev.nexora.runtime').strip()!=installed:
        raise SystemExit(f'Installed package path changed during verification: {name}')
    if hashlib.sha256(pulled.read_bytes()).hexdigest() != expected_hash:
        raise SystemExit('Installed APK hash differs from verified final APK')
    adb('logcat', '-c')
    # A deliberately rejected startup never completes ActivityManager's -W wait.
    # The functional/security marker below remains mandatory for every case.
    adb('shell', 'am', 'start', '-n', 'dev.nexora.runtime/' + launchable_activity(apk), check=positive)
    for _ in range(40):
        log = adb('logcat', '-d', '-s', 'NexoraRuntime:I', 'NexoraGuard:I', '*:S')
        if 'UNEXPECTED_FAILURE' in log:
            dump_failure_logcat()
            raise SystemExit(f'Unrelated Android runtime failure: {name}')
        if expected in log:
            break
        if 'NEXORA_RUNTIME_OK' in log or 'NEXORA_RUNTIME_REJECTED' in log or 'NEXORA_GUARD_REJECTED' in log:
            dump_failure_logcat()
            raise SystemExit(f'Android returned the wrong security outcome: {name}')
        time.sleep(0.5)
    else:
        dump_failure_logcat()
        raise SystemExit(f'Android execution evidence timed out: {name}')
    results[name] = {'installed_sha256': expected_hash, 'result': expected}
    if name in ['runtime','diversified'] and guarded:
        match = re.search(r'NEXORA_GUARD_STATUS=(\d+)', log)
        if match is None:
            raise SystemExit('Protected app did not execute its startup guard')
        status = int(match.group(1))
        if not status & (1 << 25):
            raise SystemExit('Installed app did not verify its integrity graph')
        if bool(status & (1 << 24)) != (evidence['rasp_mode'] == 'report_only'):
            raise SystemExit('Installed RASP policy differs from selected mode')
        if status & 0xffff == 0:
            raise SystemExit('Emulator RASP observation was not collected')
        evidence['rasp_runtime' if name=='runtime' else 'diversified_rasp_runtime'] = {'mode': evidence['rasp_mode'],
            'signals_evaluated': status & 0xffff, 'risk_level': (status >> 16) & 0xff,
            'normal_execution_allowed': True}
evidence['android_execution'] = 'passed'
if 'diversity' in evidence:evidence['diversity']['android_execution']='passed'
evidence['device'] = {
    'sdk': adb('shell', 'getprop', 'ro.build.version.sdk').strip(),
    'abi': adb('shell', 'getprop', 'ro.product.cpu.abi').strip(),
    'fingerprint': adb('shell', 'getprop', 'ro.build.fingerprint').strip()}
evidence['execution_results'] = results
(root/'evidence.json').write_text(json.dumps(evidence, indent=2)+'\n')
print(f'ANDROID_RUNTIME_OK: exact installed artifacts={len(results)}, guarded={guarded}')
