#!/usr/bin/env python3
"""Build the "real fixture" (route D, informe-prueba-real §2, opcion D):
a small but FUNCTIONAL test app with no signature verification of
its own, to be protected with Maximum and tested on a real phone.

What it does (all real behaviour, not a marker-only fixture):
  - buttons that save / read a note file in internal storage,
  - a network call (HTTPS GET, background thread, result on screen),
  - a ListView with items (tap one, the status line shows it),
  - a background Service that appends a heartbeat line to a file,
  - a REAL native library (.so, two libs with a DT_NEEDED edge,
    same pattern as the B3 foreign libs) with a JNI method whose
    return value (42) is asserted at startup.

Startup self-check (never throws: the app must stay usable for
manual testing): native value + file round-trip, logged as
NEXORA_REAL_FIXTURE_OK / NEXORA_REAL_FIXTURE_FAIL under the tag
NexoraRealFixture and shown in the status line.

Build notes (deliberate constraints, learned from the runtime
fixture):
  - Java sources, compiled with javac against android.jar and
    dexed with d8: hand-written smali would be unmaintainable for
    a UI app, and the packer already protects real Java-built APKs
    (Phase F task 6 round-trips).
  - No lambdas, no anonymous classes, no reflection, no
    getClass()/Class.* references: the packer's inspect_access
    guard refuses reflective DEX, and explicit named classes keep
    the rename/obfuscation inventory predictable.
  - No reference to dev.nexora.shield.PackedApplication: that
    class only exists in the protector stub DEX, so Java cannot
    compile against it (the runtime fixture calls it from smali).
    The keystore probe therefore does NOT run in this fixture; the
    standard fixture APKs already carry it for the phone test.
  - Package dev.nexora.fixture (distinct from dev.nexora.runtime)
    so its diagnostic/state files never collide with the standard
    fixture's, and its label contains no renamed class name
    (O.1.3 gate, same precedent as the runtime fixture).
"""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument('output', type=Path)
parser.add_argument('--java', default='java')
parser.add_argument('--javac', default=None, help='javac binary (default: $JAVA_HOME/bin/javac)')
parser.add_argument('--d8', default=None, help='d8 binary (default: build-tools d8 next to --aapt2)')
parser.add_argument('--smali', type=Path, required=False, default=None)
parser.add_argument('--aapt2', type=Path, required=True)
parser.add_argument('--android-jar', type=Path, required=True)
parser.add_argument('--min-sdk', type=int, default=28)
parser.add_argument('--ndk', type=Path, default=None,
                    help='Android NDK root (default: $ANDROID_NDK_HOME)')
args = parser.parse_args()
args.output.mkdir(parents=True, exist_ok=False)

javac = args.javac or os.path.join(os.environ['JAVA_HOME'], 'bin', 'javac')
d8 = args.d8
if d8 is None:
    d8 = str(Path(args.aapt2).parent / 'd8')
ndk = args.ndk
if ndk is None and os.environ.get('ANDROID_NDK_HOME'):
    ndk = Path(os.environ['ANDROID_NDK_HOME'])
if ndk is None:
    parser.error('--with-foreign-libs style native build requires --ndk or ANDROID_NDK_HOME')

java_dir = args.output / 'java/dev/nexora/fixture'
java_dir.mkdir(parents=True)

(java_dir / 'Probe.java').write_text('''package dev.nexora.fixture;

// Small pure methods the protector's executor runtime covers
// (literal-only String() getter, literal constant getter,
// pure-integer method). Maximum's flow layer fails closed on a DEX
// with no runtime-eligible method at all ("protecting nothing is
// a no-op"), so a real app without one such method could not be
// protected with Maximum either; real apps (VPN, Player) have
// them, and this fixture carries its own. The startup self-check
// calls sum() and secret(), so a broken flow rewrite fails loudly
// instead of silently.
public final class Probe {
    public static String secret() {
        return "Nexora real fixture";
    }

    public static int constant() {
        return 0x13579bdf;
    }

    public static int sum(int a, int b) {
        return a + b;
    }

    private Probe() {
    }
}
''', encoding='utf-8')

(java_dir / 'NativeProbe.java').write_text('''package dev.nexora.fixture;

public final class NativeProbe {
    static {
        System.loadLibrary("fixturea");
    }

    public static native int nativeValue();

    private NativeProbe() {
    }
}
''', encoding='utf-8')

(java_dir / 'FixtureService.java').write_text('''package dev.nexora.fixture;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public class FixtureService extends Service {
    static final String TAG = "NexoraRealFixture";

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String line = "latido " + System.currentTimeMillis() + "\\n";
        try {
            File out = new File(getFilesDir(), "service.log");
            FileOutputStream fos = new FileOutputStream(out, true);
            try {
                fos.write(line.getBytes(StandardCharsets.UTF_8));
            } finally {
                fos.close();
            }
            Log.i(TAG, "Servicio en marcha, latido escrito");
        } catch (IOException e) {
            Log.i(TAG, "Servicio: no se pudo escribir service.log");
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        Log.i(TAG, "Servicio detenido");
        super.onDestroy();
    }
}
''', encoding='utf-8')

(java_dir / 'MainActivity.java').write_text('''package dev.nexora.fixture;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

public class MainActivity extends Activity
        implements View.OnClickListener, AdapterView.OnItemClickListener {
    static final String TAG = "NexoraRealFixture";
    static final int ID_SAVE = 1;
    static final int ID_READ = 2;
    static final int ID_NET = 3;
    static final int ID_SERVICE = 4;

    private TextView status;
    private boolean serviceRunning;

    private static final class NetworkTask implements Runnable {
        private final MainActivity activity;

        NetworkTask(MainActivity activity) {
            this.activity = activity;
        }

        @Override
        public void run() {
            String result;
            HttpURLConnection conn = null;
            try {
                URL url = new URL("https://example.com/");
                conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(8000);
                conn.setRequestMethod("GET");
                int code = conn.getResponseCode();
                InputStream in = conn.getInputStream();
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                byte[] chunk = new byte[512];
                int read = in.read(chunk);
                if (read > 0) {
                    buf.write(chunk, 0, read);
                }
                in.close();
                result = "Red: HTTP " + code + ", " + buf.size() + " B leidos";
            } catch (IOException e) {
                result = "Red: error de red (sin conexion o tiempo agotado)";
            } catch (Throwable t) {
                result = "Red: error inesperado";
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
            final String shown = result;
            activity.runOnUiThread(new StatusUpdater(activity, shown));
            Log.i(TAG, result);
        }
    }

    private static final class StatusUpdater implements Runnable {
        private final MainActivity activity;
        private final String text;

        StatusUpdater(MainActivity activity, String text) {
            this.activity = activity;
            this.text = text;
        }

        @Override
        public void run() {
            activity.setStatus(text);
        }
    }

    private void setStatus(String text) {
        status.setText(text);
    }

    private Button makeButton(LinearLayout parent, int id, String label) {
        Button b = new Button(this);
        b.setId(id);
        b.setText(label);
        b.setOnClickListener(this);
        parent.addView(b);
        return b;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        status = new TextView(this);
        status.setText("Nexora Real Fixture: iniciando autoprueba...");
        root.addView(status);
        makeButton(root, ID_SAVE, "Guardar nota");
        makeButton(root, ID_READ, "Leer nota");
        makeButton(root, ID_NET, "Llamar red");
        makeButton(root, ID_SERVICE, "Iniciar servicio");
        ListView list = new ListView(this);
        String[] items = new String[]{
                "Primer elemento", "Segundo elemento", "Tercer elemento",
                "Cuarto elemento", "Quinto elemento", "Sexto elemento",
                "Septimo elemento", "Octavo elemento"};
        ArrayAdapter<String> adapter = new ArrayAdapter<String>(
                this, android.R.layout.simple_list_item_1, items);
        list.setAdapter(adapter);
        list.setOnItemClickListener(this);
        root.addView(list);
        setContentView(root);

        // Startup self-check: native call + file round-trip. Never
        // throws: a failure is logged and shown, the app stays usable
        // so Pedro can still test every function by hand.
        String check;
        try {
            int nativeValue = NativeProbe.nativeValue();
            int probeSum = Probe.sum(20, 22);
            String probeSecret = Probe.secret();
            if (nativeValue != 42) {
                check = "NEXORA_REAL_FIXTURE_FAIL: nativo=" + nativeValue;
            } else if (probeSum != 42 || probeSecret == null) {
                check = "NEXORA_REAL_FIXTURE_FAIL: probe sum=" + probeSum;
            } else {
                File probe = new File(getFilesDir(), "autoprueba.txt");
                FileOutputStream fos = new FileOutputStream(probe);
                try {
                    fos.write("autoprueba".getBytes(StandardCharsets.UTF_8));
                } finally {
                    fos.close();
                }
                FileInputStream fis = new FileInputStream(probe);
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                byte[] chunk = new byte[64];
                int read = fis.read(chunk);
                fis.close();
                if (read > 0) {
                    buf.write(chunk, 0, read);
                }
                String back = new String(buf.toByteArray(), StandardCharsets.UTF_8);
                if (read != 10 || !"autoprueba".equals(back)) {
                    check = "NEXORA_REAL_FIXTURE_FAIL: archivo=" + read + " B";
                } else {
                    check = "NEXORA_REAL_FIXTURE_OK";
                }
            }
        } catch (Throwable t) {
            check = "NEXORA_REAL_FIXTURE_FAIL: excepcion en autoprueba";
        }
        Log.i(TAG, check);
        setStatus("Autoprueba: " + check + " (nativo=42, probe OK esperados)");
    }

    @Override
    public void onClick(View v) {
        int id = v.getId();
        if (id == ID_SAVE) {
            String note = "Nota de prueba Nexora Shield - " + System.currentTimeMillis();
            try {
                File out = new File(getFilesDir(), "nota.txt");
                FileOutputStream fos = new FileOutputStream(out);
                try {
                    fos.write(note.getBytes(StandardCharsets.UTF_8));
                } finally {
                    fos.close();
                }
                setStatus("Nota guardada: " + note);
                Log.i(TAG, "Nota guardada");
            } catch (IOException e) {
                setStatus("Guardar nota: error de escritura");
            }
        } else if (id == ID_READ) {
            try {
                File in = new File(getFilesDir(), "nota.txt");
                FileInputStream fis = new FileInputStream(in);
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                byte[] chunk = new byte[256];
                int read;
                while ((read = fis.read(chunk)) != -1) {
                    buf.write(chunk, 0, read);
                }
                fis.close();
                String text = new String(buf.toByteArray(), StandardCharsets.UTF_8);
                if (text.length() > 80) {
                    text = text.substring(0, 80) + "...";
                }
                setStatus("Nota leida: " + text);
            } catch (IOException e) {
                setStatus("Leer nota: aun no hay nota guardada");
            }
        } else if (id == ID_NET) {
            setStatus("Red: llamando a https://example.com/ ...");
            new Thread(new NetworkTask(this)).start();
        } else if (id == ID_SERVICE) {
            Intent intent = new Intent(this, FixtureService.class);
            if (serviceRunning) {
                stopService(intent);
                serviceRunning = false;
                setStatus("Servicio detenido");
            } else {
                startService(intent);
                serviceRunning = true;
                setStatus("Servicio iniciado (latido en service.log)");
            }
        }
    }

    @Override
    public void onItemClick(AdapterView<?> parent, View view, int position, long rowId) {
        Object item = parent.getItemAtPosition(position);
        setStatus("Elegido: " + String.valueOf(item) + " (" + position + ")");
    }
}
''', encoding='utf-8')

# Compile Java against android.jar, then dex with d8.
classes_dir = args.output / 'classes'
classes_dir.mkdir()
subprocess.run([javac, '-source', '8', '-target', '8',
                '-bootclasspath', str(args.android_jar),
                '-d', str(classes_dir),
                str(java_dir / 'Probe.java'),
                str(java_dir / 'NativeProbe.java'),
                str(java_dir / 'FixtureService.java'),
                str(java_dir / 'MainActivity.java')],
               check=True)
dex_dir = args.output / 'dex'
dex_dir.mkdir()
# d8 rejects a directory as program input ("Unsupported source
# file type"); pass the .class files explicitly.
class_files = sorted(str(p) for p in classes_dir.rglob('*.class'))
subprocess.run([d8, '--min-api', '24', '--output', str(dex_dir),
                *class_files],
               check=True)

manifest = args.output / 'AndroidManifest.xml'
manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.nexora.fixture">
<uses-sdk android:minSdkVersion="{args.min_sdk}" android:targetSdkVersion="35"/>
<uses-permission android:name="android.permission.INTERNET"/>
<application android:label="Nexora Real Fixture" android:hasCode="true" android:extractNativeLibs="true">
<activity android:name=".MainActivity" android:exported="true"><intent-filter>
<action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/>
</intent-filter></activity>
<service android:name=".FixtureService" android:exported="false"/>
</application></manifest>''')
subprocess.run([str(args.aapt2), 'link', '-o', str(args.output / 'resources.apk'),
                '--manifest', str(manifest), '-I', str(args.android_jar)], check=True)

# Real native libs: libfixtureb.so is the dependency (DT_NEEDED
# target); libfixturea.so links against it and exports the JNI
# method (22 + 20 = 42). Same pattern as the B3 foreign libs:
# 16 KB-aligned segments, three ABIs (the API 24 emulator image
# is 32-bit x86).
ndk = Path(ndk)
clang = ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang'
if not clang.exists():
    parser.error(f'pinned NDK clang not found at {clang}')
native_src = args.output / 'fixture-native'
native_src.mkdir(parents=True)
(native_src / 'libfixtureb.c').write_text('''/* Real-fixture lib B: DT_NEEDED dependency of libfixturea. */
#include <jni.h>
__attribute__((visibility("default"))) int fixture_b_value(void) { return 20; }
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm; (void)reserved;
    return JNI_VERSION_1_6;
}
''')
(native_src / 'libfixturea.c').write_text('''/* Real-fixture lib A: JNI entry, depends on libfixtureb. */
#include <jni.h>
extern int fixture_b_value(void);
JNIEXPORT jint JNICALL
Java_dev_nexora_fixture_NativeProbe_nativeValue(JNIEnv *env, jclass clazz) {
    (void)env; (void)clazz;
    return 22 + fixture_b_value();
}
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm; (void)reserved;
    return JNI_VERSION_1_6;
}
''')
native_libs = {}
for abi, target in (('arm64-v8a', 'aarch64-linux-android24'),
                    ('x86_64', 'x86_64-linux-android24'),
                    ('x86', 'i686-linux-android24')):
    abi_dir = native_src / abi
    abi_dir.mkdir()
    page = ['-Wl,-z,max-page-size=16384']
    subprocess.run([str(clang), f'--target={target}', '-shared', '-fPIC',
                    '-Wl,-soname,libfixtureb.so', *page,
                    '-o', str(abi_dir / 'libfixtureb.so'),
                    str(native_src / 'libfixtureb.c')], check=True)
    subprocess.run([str(clang), f'--target={target}', '-shared', '-fPIC',
                    '-Wl,-soname,libfixturea.so', *page,
                    '-o', str(abi_dir / 'libfixturea.so'),
                    str(native_src / 'libfixturea.c'),
                    str(abi_dir / 'libfixtureb.so')], check=True)
    for name in ('libfixturea.so', 'libfixtureb.so'):
        native_libs[f'lib/{abi}/{name}'] = (abi_dir / name).read_bytes()

with zipfile.ZipFile(args.output / 'resources.apk') as original, \
        zipfile.ZipFile(args.output / 'baseline-unsigned.apk', 'w') as output:
    for entry in original.infolist():
        output.writestr(entry, original.read(entry))
    output.writestr('classes.dex', (dex_dir / 'classes.dex').read_bytes())
    for entry_name, data in sorted(native_libs.items()):
        output.writestr(entry_name, data)
fd = os.open(args.output / 'root.key', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'wb') as handle:
    handle.write(os.urandom(32))
print('Real fixture built; private root not printed')
print(f'Native fixture libs built: {sorted(native_libs)}')
