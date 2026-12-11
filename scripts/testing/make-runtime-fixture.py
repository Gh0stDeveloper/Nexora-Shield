#!/usr/bin/env python3
"""Build an installable baseline APK with explicit string/VM golden methods."""
import argparse
import base64
import hashlib
import os
import struct
from pathlib import Path
import subprocess
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument('output', type=Path)
parser.add_argument('--java', default='java')
parser.add_argument('--smali', type=Path, required=True)
parser.add_argument('--aapt2', type=Path, required=True)
parser.add_argument('--android-jar', type=Path, required=True)
# Round 10 phase E: the protected-boot job builds a second baseline
# with minSdk 24 so the on-disk loader leg can install it on an API
# 24 emulator (a minSdk 28 baseline cannot install there:
# INSTALL_FAILED_OLDER_SDK). Default 28 preserves the existing leg.
parser.add_argument('--min-sdk', type=int, default=28)
# Round 11 Fase B task 3 (B3): opt-in foreign native libraries. When
# set, the fixture also ships two REAL foreign .so files per ABI
# (arm64-v8a + x86_64 + x86, compiled here with the pinned NDK; the
# x86 set exists because the API 24 emulator image is 32-bit x86 —
# Phase O run 48239866473 died with INSTALL_FAILED_NO_MATCHING_ABIS
# when only the two 64-bit ABIs shipped):
# libforeigna.so exports the JNI method the fixture calls and has a
# DT_NEEDED edge on libforeignb.so, proving the B2 preload order and
# soname-cache resolution on the emulator legs. When unset (every
# existing leg), the output is byte-identical to before this flag
# existed: no NativeProbe class, no lib/ entries, no native check.
parser.add_argument('--with-foreign-libs', action='store_true')
parser.add_argument('--ndk', type=Path, default=None,
                    help='Android NDK root (default: $ANDROID_NDK_HOME); '
                         'required with --with-foreign-libs')
args = parser.parse_args()
args.output.mkdir(parents=True, exist_ok=False)
source = args.output / 'smali/dev/nexora/runtime'
source.mkdir(parents=True)
probe = 'Nexora_🔒_runtime_فارسی'
digest = base64.b64encode(hashlib.sha256(probe.encode()).digest()).decode()
(source / 'Probe.smali').write_text(f'''.class public final Ldev/nexora/runtime/Probe;
.super Ljava/lang/Object;
.source "Probe.java"
.field public static final untouched:Ljava/lang/String; = "preserved public constant"

.method public static secret()Ljava/lang/String;
    .registers 1
    const-string v0, "{probe}"
    return-object v0
.end method

.method public static sum(II)I
    .registers 3
    if-lt p0, p1, :reverse
    add-int v0, p0, p1
    return v0
    :reverse
    add-int v0, p1, p0
    return v0
.end method

.method public static unsupportedNaN()F
    .registers 1
    const v0, 0x7fc00001
    return v0
.end method

.method public static unsupportedByte()B
    .registers 1
    const/4 v0, 0x7
    return v0
.end method
''', encoding='utf-8')
(source / 'MainActivity.smali').write_text(f'''.class public Ldev/nexora/runtime/MainActivity;
.super Landroid/app/Activity;

.method public constructor <init>()V
    .registers 1
    invoke-direct {{p0}}, Landroid/app/Activity;-><init>()V
    return-void
.end method

.method protected onCreate(Landroid/os/Bundle;)V
    .registers 7
    invoke-super {{p0, p1}}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V
    :try_start
    invoke-static {{}}, Ldev/nexora/runtime/Probe;->secret()Ljava/lang/String;
    move-result-object v0
    const-string v1, "SHA-256"
    invoke-static {{v1}}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v1
    const-string v2, "UTF-8"
    invoke-virtual {{v0, v2}}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B
    move-result-object v0
    invoke-virtual {{v1, v0}}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    const/4 v1, 0x2
    invoke-static {{v0, v1}}, Landroid/util/Base64;->encodeToString([BI)Ljava/lang/String;
    move-result-object v0
    const-string v1, "{digest}"
    invoke-virtual {{v1, v0}}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v0
    if-eqz v0, :failed
    invoke-static {{}}, Ldev/nexora/runtime/Probe;->secret()Ljava/lang/String;
    move-result-object v0
    invoke-static {{}}, Ldev/nexora/runtime/Probe;->secret()Ljava/lang/String;
    move-result-object v1
    if-ne v0, v1, :failed
    const v0, 0x7fffffff
    const/4 v1, 0x1
    invoke-static {{v0, v1}}, Ldev/nexora/runtime/Probe;->sum(II)I
    move-result v0
    const v1, -0x80000000
    if-ne v0, v1, :failed
    const-string v0, "NEXORA_RUNTIME_OK"
    goto :report
    :failed
    new-instance v0, Ljava/lang/AssertionError;
    invoke-direct {{v0}}, Ljava/lang/AssertionError;-><init>()V
    throw v0
    :try_end
    .catch Ljava/lang/Throwable; {{:try_start .. :try_end}} :catch
    :catch
    move-exception v0
    # Round 11 Paso 0: the device test only saw the marker
    # (UNEXPECTED_FAILURE) and never the exception behind it, so a
    # provider/loader crash was undiagnosable from the job log.
    # Log the exception first, under the same tag the test already
    # watches, so the next failure names its cause. Throwable
    # .toString() already renders "ClassName: message" — one call,
    # no reflective references: `inspect_access` (runtime_assets.rs)
    # refuses any DEX that references Object.getClass or Class.*,
    # so getClass()/getName() here broke the JNI staging step
    # ("foreign or reflective asset manager access requires a
    # verified binder", Phase O run 47580951189). Test-only
    # fixture code.
    invoke-virtual {{v0}}, Ljava/lang/Object;->toString()Ljava/lang/String;
    move-result-object v1
    const-string v2, "NexoraRuntime"
    invoke-static {{v2, v1}}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    # Round 11 Paso 0, attempt 14: toString() alone does not name
    # the throw site (Phase O run 47640954837: "NullPointerException:
    # asset" on API 24 with the on-disk loader now working and
    # dex2oat green). Log the full stack trace too —
    # printStackTrace(PrintWriter) needs no reflection and no
    # getClass(), so inspect_access still passes. Test-only
    # fixture code.
    new-instance v3, Ljava/io/StringWriter;
    invoke-direct {{v3}}, Ljava/io/StringWriter;-><init>()V
    new-instance v4, Ljava/io/PrintWriter;
    invoke-direct {{v4, v3}}, Ljava/io/PrintWriter;-><init>(Ljava/io/Writer;)V
    invoke-virtual {{v0, v4}}, Ljava/lang/Throwable;->printStackTrace(Ljava/io/PrintWriter;)V
    invoke-virtual {{v4}}, Ljava/io/PrintWriter;->flush()V
    invoke-virtual {{v3}}, Ljava/io/StringWriter;->toString()Ljava/lang/String;
    move-result-object v1
    const-string v2, "NexoraRuntime"
    invoke-static {{v2, v1}}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    instance-of v1, v0, Ljava/lang/SecurityException;
    if-nez v1, :rejected
    instance-of v1, v0, Ljava/lang/ExceptionInInitializerError;
    if-eqz v1, :unexpected
    invoke-virtual {{v0}}, Ljava/lang/Throwable;->getCause()Ljava/lang/Throwable;
    move-result-object v0
    instance-of v1, v0, Ljava/lang/SecurityException;
    if-eqz v1, :unexpected
    :rejected
    const-string v0, "NEXORA_RUNTIME_REJECTED"
    goto :report
    :unexpected
    const-string v0, "NEXORA_RUNTIME_UNEXPECTED_FAILURE"
    :report
    const-string v1, "NexoraRuntime"
    invoke-static {{v1, v0}}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I
    invoke-virtual {{p0, v0}}, Landroid/app/Activity;->setTitle(Ljava/lang/CharSequence;)V
    # Round 11 keystore probe (2026-12-10, Pedro's Redmi 14C):
    # the rewrap fails at boot inside NexoraProvider.onCreate
    # with NoSuchAlgorithmException for AES in AndroidKeyStore,
    # and Maximum dies there — so the question (timing vs the
    # phone's keystore) can only be answered LATE, once the app
    # has fully booted. This call runs the probe here, in the
    # launcher activity's onCreate, after the runtime check
    # above has already reported its marker: it appends a PROBE
    # section to the same diagnostic file the boot failure
    # wrote, and it never affects the marker — its own try
    # region swallows any Throwable, and the probe itself is
    # best-effort (runKeystoreProbe never throws). The call
    # goes through the PackedApplication trampoline because the
    # packed DEX cannot reference PackedDexLoader directly.
    :try_probe
    invoke-static {{p0}}, Ldev/nexora/shield/PackedApplication;->runKeystoreProbe(Landroid/content/Context;)V
    :try_probe_end
    .catch Ljava/lang/Throwable; {{:try_probe .. :try_probe_end}} :probe_failed
    :probe_failed
    return-void
.end method
''', encoding='utf-8')

constant_methods = [
    ('booleanConstant', 'Z', 'const/4 v0, 0x1', 'return v0'),
    ('constant', 'I', 'const v0, 0x13579bdf', 'return v0'),
    ('longConstant', 'J', 'const-wide v0, 0x123456789abcdefL', 'return-wide v0'),
    ('floatConstant', 'F', 'const/high16 v0, -0x80000000', 'return v0'),
    ('doubleConstant', 'D', 'const-wide/high16 v0, 0x4004000000000000L', 'return-wide v0'),
]
probe_source=source/'Probe.smali'
with probe_source.open('a') as out:
    for name,kind,load,ret in constant_methods:
        out.write(f'\n.method public static {name}(){kind}\n    .registers 2\n    {load}\n    {ret}\n.end method\n')
(source/'QA.smali').write_text('''.class public final Ldev/nexora/runtime/QA;
.super Ljava/lang/Object;
.method public static assertDigest(Ljava/lang/String;Ljava/lang/String;)V
    .registers 5
    const-string v0, "SHA-256"
    invoke-static {v0}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
    move-result-object v0
    const-string v1, "UTF-8"
    invoke-virtual {p0, v1}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B
    move-result-object v1
    invoke-virtual {v0, v1}, Ljava/security/MessageDigest;->digest([B)[B
    move-result-object v0
    const/4 v1, 0x2
    invoke-static {v0, v1}, Landroid/util/Base64;->encodeToString([BI)Ljava/lang/String;
    move-result-object v0
    invoke-virtual {p1, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v0
    if-nez v0, :ok
    new-instance v0, Ljava/lang/AssertionError;
    invoke-direct {v0}, Ljava/lang/AssertionError;-><init>()V
    throw v0
    :ok
    return-void
.end method
''')
checks=[]
values={'Z':'true','I':str(0x13579bdf),'J':str(0x123456789abcdef),'F':str(-2147483648),'D':str(struct.unpack('<q',struct.pack('<d',2.5))[0])}
for name,kind,_,_ in constant_methods:
    wide=kind in ['J','D']
    code=f'    invoke-static {{}}, Ldev/nexora/runtime/Probe;->{name}(){kind}\n    '+('move-result-wide' if wide else 'move-result')+' v0\n'
    if kind=='F':
        code+='    invoke-static {v0}, Ljava/lang/Float;->floatToRawIntBits(F)I\n    move-result v0\n'
    elif kind=='D':
        code+='    invoke-static {v0, v1}, Ljava/lang/Double;->doubleToRawLongBits(D)J\n    move-result-wide v0\n'
    owner,ty=('Boolean','Z') if kind=='Z' else ('Long','J') if wide else ('Integer','I')
    registers='{v0, v1}' if wide else '{v0}'
    code+=f'    invoke-static {registers}, Ljava/lang/{owner};->toString({ty})Ljava/lang/String;\n    move-result-object v0\n'
    expected=base64.b64encode(hashlib.sha256(values[kind].encode()).digest()).decode()
    code+=f'    const-string v1, "{expected}"\n    invoke-static {{v0, v1}}, Ldev/nexora/runtime/QA;->assertDigest(Ljava/lang/String;Ljava/lang/String;)V\n'
    checks.append(code)
activity=source/'MainActivity.smali'
body=activity.read_text().replace('    const-string v0, "NEXORA_RUNTIME_OK"', ''.join(checks)+'    const-string v0, "NEXORA_RUNTIME_OK"')
activity.write_text(body)

asset_payload=b'Nexora private asset v1\x00\xff'+bytes(range(256))*20
asset_cases=[('secret-data.bin',asset_payload),('guard-probe.bin',b'nexora integrity resource fixture v1')]
asset_calls=[]
for name,data in asset_cases:
    expected=base64.b64encode(hashlib.sha256(data).digest()).decode()
    for mode in [0,1]:
        asset_calls.append(f'''    invoke-virtual {{p0}}, Landroid/app/Activity;->getAssets()Landroid/content/res/AssetManager;
    move-result-object v0
    const-string v1, "{name}"
    const-string v2, "{expected}"
    const/4 v3, 0x{mode:x}
    invoke-static {{v0, v1, v2, v3}}, Ldev/nexora/runtime/QA;->assertAsset(Landroid/content/res/AssetManager;Ljava/lang/String;Ljava/lang/String;I)V
''')
activity.write_text(activity.read_text().replace('    const-string v0, "NEXORA_RUNTIME_OK"',''.join(asset_calls)+'    const-string v0, "NEXORA_RUNTIME_OK"'))
with (source/'QA.smali').open('a') as out:
    out.write((Path(__file__).with_name('runtime-asset-qa.smali')).read_text())

with (source/'QA.smali').open('a') as out:
    out.write('''
.method public static assertSum(III)V
    .registers 4
    invoke-static {p0,p1}, Ldev/nexora/runtime/Probe;->sum(II)I
    move-result v0
    if-eq v0, p2, :ok
    new-instance v0, Ljava/lang/AssertionError;
    invoke-direct {v0}, Ljava/lang/AssertionError;-><init>()V
    throw v0
    :ok
    return-void
.end method
''')
checks=[]
for a,b,expected in [(1,2,3),(-18,9,-9),(-2147483648,-1,2147483647)]:
    checks.append(f'''    const v0, {a:#x}
    const v1, {b:#x}
    const v2, {expected:#x}
    invoke-static {{v0,v1,v2}}, Ldev/nexora/runtime/QA;->assertSum(III)V
''')
activity.write_text(activity.read_text().replace('    const-string v0, "NEXORA_RUNTIME_OK"',''.join(checks)+'    const-string v0, "NEXORA_RUNTIME_OK"'))

# B3: with foreign libs, MainActivity also calls the foreign JNI
# method and asserts its exact return value (22 + 20 = 42 = 0x2a;
# the 20 comes from libforeignb through libforeigna's DT_NEEDED, so
# the marker proves preload order, soname-cache resolution and the
# foreign JNI binding in one boot). Inserted last, before the same
# anchor every other check uses; a mismatch throws AssertionError,
# which the catch maps to NEXORA_RUNTIME_UNEXPECTED_FAILURE.
if args.with_foreign_libs:
    (source / 'NativeProbe.smali').write_text('''.class public final Ldev/nexora/runtime/NativeProbe;
.super Ljava/lang/Object;
.source "NativeProbe.java"

.method static constructor <clinit>()V
    .registers 1
    const-string v0, "foreigna"
    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V
    return-void
.end method

.method public static native nativeValue()I
.end method
''')
    native_check = '''    invoke-static {}, Ldev/nexora/runtime/NativeProbe;->nativeValue()I
    move-result v0
    const/16 v1, 0x2a
    if-ne v0, v1, :failed
'''
    activity.write_text(activity.read_text().replace(
        '    const-string v0, "NEXORA_RUNTIME_OK"', native_check + '    const-string v0, "NEXORA_RUNTIME_OK"'))

# NOTE (O.1.3, run 47374479765): the application label must NOT contain the
# word "QA". The O.1.3 gate (crates/shield-core/src/apk_compat.rs,
# guard_text_reference) scans every manifest pool string as a reference value
# and matches a renamed class's simple name as a whole token, so the old label
# "Nexora Runtime QA" collided with the fixture's own renamed class
# Ldev/nexora/runtime/QA; and the linked resource rewrite can only relink
# strings that resolve to a renamed class, never a human label. There is no
# keep-rule input in the tree, so the fixture de-collides its label instead
# (same precedent as R6.3 #14, where fixture data avoids renamed names).
manifest = args.output / 'AndroidManifest.xml'
manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.nexora.runtime">
<uses-sdk android:minSdkVersion="{args.min_sdk}" android:targetSdkVersion="35"/>
<application android:label="Nexora Runtime" android:hasCode="true" android:extractNativeLibs="true">
<activity android:name=".MainActivity" android:exported="true"><intent-filter>
<action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/>
</intent-filter></activity></application></manifest>''')
subprocess.run([str(args.aapt2), 'link', '-o', str(args.output / 'resources.apk'), '--manifest', str(manifest), '-I', str(args.android_jar)], check=True)
classpath = os.pathsep.join(str(p) for p in sorted(args.smali.glob('*.jar')))
subprocess.run([args.java, '-cp', classpath, 'com.android.tools.smali.smali.Main', 'assemble', str(args.output/'smali'), '--jobs', '1', '--api', '24', '--output', str(args.output/'classes.dex')], check=True)
# B3: compile the two foreign libraries per ABI with the pinned NDK
# clang. libforeignb.so is the dependency (DT_NEEDED target);
# libforeigna.so links against it and exports the fixture's JNI
# method. Segments are 16 KB-aligned (-z max-page-size=16384) so the
# API 35 leg proves the linker accepts the memfd-loaded bytes.
foreign_libs = {}
if args.with_foreign_libs:
    ndk = args.ndk
    if ndk is None and os.environ.get('ANDROID_NDK_HOME'):
        ndk = Path(os.environ['ANDROID_NDK_HOME'])
    if ndk is None:
        parser.error('--with-foreign-libs requires --ndk or ANDROID_NDK_HOME')
    clang = ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang'
    if not clang.exists():
        parser.error(f'pinned NDK clang not found at {clang}')
    native_src = args.output / 'foreign-native'
    native_src.mkdir(parents=True)
    (native_src / 'libforeignb.c').write_text('''/* B3 foreign fixture lib B: DT_NEEDED dependency of libforeigna. */
#include <jni.h>
__attribute__((visibility("default"))) int foreign_b_value(void) { return 20; }
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm; (void)reserved;
    return JNI_VERSION_1_6;
}
''')
    (native_src / 'libforeigna.c').write_text('''/* B3 foreign fixture lib A: JNI entry, depends on libforeignb. */
#include <jni.h>
extern int foreign_b_value(void);
JNIEXPORT jint JNICALL
Java_dev_nexora_runtime_NativeProbe_nativeValue(JNIEnv *env, jclass clazz) {
    (void)env; (void)clazz;
    return 22 + foreign_b_value();
}
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm; (void)reserved;
    return JNI_VERSION_1_6;
}
''')
    for abi, target in (('arm64-v8a', 'aarch64-linux-android24'),
                        ('x86_64', 'x86_64-linux-android24'),
                        ('x86', 'i686-linux-android24')):
        abi_dir = native_src / abi
        abi_dir.mkdir()
        page = ['-Wl,-z,max-page-size=16384']
        subprocess.run([str(clang), f'--target={target}', '-shared', '-fPIC',
                        '-Wl,-soname,libforeignb.so', *page,
                        '-o', str(abi_dir / 'libforeignb.so'),
                        str(native_src / 'libforeignb.c')], check=True)
        subprocess.run([str(clang), f'--target={target}', '-shared', '-fPIC',
                        '-Wl,-soname,libforeigna.so', *page,
                        '-o', str(abi_dir / 'libforeigna.so'),
                        str(native_src / 'libforeigna.c'),
                        str(abi_dir / 'libforeignb.so')], check=True)
        for name in ('libforeigna.so', 'libforeignb.so'):
            foreign_libs[f'lib/{abi}/{name}'] = (abi_dir / name).read_bytes()

with zipfile.ZipFile(args.output/'resources.apk') as original, zipfile.ZipFile(args.output/'baseline-unsigned.apk', 'w') as output:
    for entry in original.infolist(): output.writestr(entry, original.read(entry))
    output.writestr('classes.dex', (args.output/'classes.dex').read_bytes())
    for name,data in asset_cases: output.writestr('assets/'+name,data)
    for entry_name, data in sorted(foreign_libs.items()):
        output.writestr(entry_name, data)
fd = os.open(args.output/'root.key', os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
with os.fdopen(fd, 'wb') as handle: handle.write(os.urandom(32))
print('Installable runtime fixture built; private root not printed')
if args.with_foreign_libs:
    print(f'Foreign native fixture libs built: {sorted(foreign_libs)}')
