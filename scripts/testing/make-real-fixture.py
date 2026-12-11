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

Redesign (2026-12-11, Pedro's request): the fixture now looks like
a real app instead of a test layout — true-black AMOLED UI
(#000000 background, #242424 surfaces, #F7F7F7 text, sober green
#38A36D accent), its own launcher icon (shield motif, generated
here with PIL), a short splash screen with logo/name before the
main screen, the 4 action buttons well spaced with clear hierarchy
and comfortable touch size, and a floating glassmorphism bottom
bar (translucent dark, thin light stroke) with the 4 main actions.
All behaviour is unchanged: same IDs, same onClick branches, same
self-check, same logs.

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

(java_dir / 'ShieldView.java').write_text('''package dev.nexora.fixture;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.view.View;

// Draws the Nexora shield mark (green outline + check) used by the
// splash screen and the header. Pure Canvas drawing: no drawable
// resource needed, so the packer has no extra resource to rewrite.
public class ShieldView extends View {
    private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint checkPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path shieldPath = new Path();
    private final Path checkPath = new Path();

    public ShieldView(Context context) {
        super(context);
        fillPaint.setStyle(Paint.Style.FILL);
        fillPaint.setColor(0x1A38A36D);
        strokePaint.setStyle(Paint.Style.STROKE);
        strokePaint.setColor(0xFF38A36D);
        strokePaint.setStrokeWidth(7f);
        strokePaint.setStrokeJoin(Paint.Join.ROUND);
        checkPaint.setStyle(Paint.Style.STROKE);
        checkPaint.setColor(0xFF38A36D);
        checkPaint.setStrokeWidth(8f);
        checkPaint.setStrokeCap(Paint.Cap.ROUND);
        checkPaint.setStrokeJoin(Paint.Join.ROUND);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth();
        float h = getHeight();
        shieldPath.reset();
        shieldPath.moveTo(w * 0.50f, h * 0.06f);
        shieldPath.lineTo(w * 0.90f, h * 0.20f);
        shieldPath.lineTo(w * 0.90f, h * 0.55f);
        shieldPath.quadTo(w * 0.90f, h * 0.78f, w * 0.50f, h * 0.95f);
        shieldPath.quadTo(w * 0.10f, h * 0.78f, w * 0.10f, h * 0.55f);
        shieldPath.lineTo(w * 0.10f, h * 0.20f);
        shieldPath.close();
        canvas.drawPath(shieldPath, fillPaint);
        canvas.drawPath(shieldPath, strokePaint);
        checkPath.reset();
        checkPath.moveTo(w * 0.32f, h * 0.50f);
        checkPath.lineTo(w * 0.45f, h * 0.64f);
        checkPath.lineTo(w * 0.70f, h * 0.36f);
        canvas.drawPath(checkPath, checkPaint);
    }
}
''', encoding='utf-8')

(java_dir / 'MainActivity.java').write_text('''package dev.nexora.fixture;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.FrameLayout;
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
    static final int ID_SAVE_NAV = 11;
    static final int ID_READ_NAV = 12;
    static final int ID_NET_NAV = 13;
    static final int ID_SERVICE_NAV = 14;

    // AMOLED palette: true black, dark surfaces, light text, sober green.
    static final int BG = 0xFF000000;
    static final int SURFACE = 0xFF242424;
    static final int CARD = 0xFF1C1C1C;
    static final int TEXT = 0xFFF7F7F7;
    static final int MUTED = 0xFFA8A8A8;
    static final int GREEN = 0xFF38A36D;
    static final int GREEN_SOFT = 0xFF7ED9A8;
    static final int GLASS = 0xD91E1E1E;
    static final int GLASS_STROKE = 0x33FFFFFF;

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

    private static final class SplashSwitcher implements Runnable {
        private final MainActivity activity;

        SplashSwitcher(MainActivity activity) {
            this.activity = activity;
        }

        @Override
        public void run() {
            activity.showMain();
        }
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private GradientDrawable rounded(int fill, int radiusDp, int strokeColor, int strokeDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(radiusDp));
        if (strokeDp > 0) {
            d.setStroke(dp(strokeDp), strokeColor);
        }
        return d;
    }

    private void setStatus(String text) {
        status.setText(text);
    }

    private Button makeButton(LinearLayout parent, int id, String label, boolean primary) {
        Button b = new Button(this);
        b.setId(id);
        b.setText(label);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setAllCaps(false);
        if (primary) {
            b.setBackground(rounded(GREEN, 14, 0, 0));
            b.setTextColor(Color.BLACK);
        } else {
            b.setBackground(rounded(SURFACE, 14, 0x8038A36D, 1));
            b.setTextColor(TEXT);
        }
        b.setOnClickListener(this);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(56));
        lp.bottomMargin = dp(12);
        parent.addView(b, lp);
        return b;
    }

    private Button makeGlassButton(LinearLayout parent, int id, String label) {
        Button b = new Button(this);
        b.setId(id);
        b.setText(label);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setAllCaps(false);
        b.setBackground(rounded(0x33FFFFFF, 12, 0, 0));
        b.setTextColor(TEXT);
        b.setOnClickListener(this);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, dp(48), 1f);
        lp.leftMargin = dp(4);
        lp.rightMargin = dp(4);
        parent.addView(b, lp);
        return b;
    }

    private TextView sectionLabel(String text) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(MUTED);
        t.setLetterSpacing(0.12f);
        return t;
    }

    private void showSplash() {
        LinearLayout splash = new LinearLayout(this);
        splash.setOrientation(LinearLayout.VERTICAL);
        splash.setGravity(Gravity.CENTER);
        splash.setBackgroundColor(BG);
        splash.setPadding(dp(32), dp(32), dp(32), dp(32));
        ShieldView logo = new ShieldView(this);
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(120), dp(120));
        logoLp.bottomMargin = dp(24);
        splash.addView(logo, logoLp);
        TextView title = new TextView(this);
        title.setText("NEXORA SHIELD");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(TEXT);
        title.setLetterSpacing(0.15f);
        title.setGravity(Gravity.CENTER);
        splash.addView(title);
        TextView sub = new TextView(this);
        sub.setText("Protección de aplicaciones");
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        sub.setTextColor(MUTED);
        sub.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        subLp.topMargin = dp(8);
        subLp.bottomMargin = dp(32);
        splash.addView(sub, subLp);
        View bar = new View(this);
        bar.setBackgroundColor(GREEN);
        splash.addView(bar, new LinearLayout.LayoutParams(dp(120), dp(3)));
        TextView loading = new TextView(this);
        loading.setText("Cargando…");
        loading.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        loading.setTextColor(MUTED);
        loading.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams loadLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        loadLp.topMargin = dp(16);
        splash.addView(loading, loadLp);
        setContentView(splash);
        new Handler(Looper.getMainLooper()).postDelayed(new SplashSwitcher(this), 1400);
    }

    private void showMain() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(BG);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(20), dp(20), dp(20));
        FrameLayout.LayoutParams contentLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT);
        root.addView(content, contentLp);

        // Header: shield mark + title.
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        ShieldView mark = new ShieldView(this);
        LinearLayout.LayoutParams markLp = new LinearLayout.LayoutParams(dp(40), dp(40));
        markLp.rightMargin = dp(12);
        header.addView(mark, markLp);
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("Nexora Shield");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(TEXT);
        titles.addView(title);
        TextView subtitle = new TextView(this);
        subtitle.setText("Fixture real · Protección activa");
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        subtitle.setTextColor(MUTED);
        titles.addView(subtitle);
        header.addView(titles);
        LinearLayout.LayoutParams headerLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        headerLp.bottomMargin = dp(20);
        content.addView(header, headerLp);

        // Status card.
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(rounded(CARD, 16, 0, 0));
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        TextView cardLabel = new TextView(this);
        cardLabel.setText("ESTADO");
        cardLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        cardLabel.setTypeface(Typeface.DEFAULT_BOLD);
        cardLabel.setTextColor(MUTED);
        cardLabel.setLetterSpacing(0.12f);
        card.addView(cardLabel);
        status = new TextView(this);
        status.setText("Nexora Real Fixture: iniciando autoprueba...");
        status.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        status.setTextColor(TEXT);
        LinearLayout.LayoutParams statusLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        statusLp.topMargin = dp(6);
        card.addView(status, statusLp);
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cardLp.bottomMargin = dp(20);
        content.addView(card, cardLp);

        // Action buttons: primary first, then the rest, well spaced.
        TextView actionsLabel = sectionLabel("ACCIONES");
        LinearLayout.LayoutParams labelLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        labelLp.bottomMargin = dp(10);
        content.addView(actionsLabel, labelLp);
        makeButton(content, ID_SAVE, "Guardar nota", true);
        makeButton(content, ID_READ, "Leer nota", false);
        makeButton(content, ID_NET, "Llamar red", false);
        makeButton(content, ID_SERVICE, "Iniciar servicio", false);

        // List section.
        TextView listLabel = sectionLabel("ELEMENTOS");
        LinearLayout.LayoutParams listLabelLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        listLabelLp.topMargin = dp(8);
        listLabelLp.bottomMargin = dp(10);
        content.addView(listLabel, listLabelLp);
        ListView list = new ListView(this);
        String[] items = new String[]{
                "Primer elemento", "Segundo elemento", "Tercer elemento",
                "Cuarto elemento", "Quinto elemento", "Sexto elemento",
                "Septimo elemento", "Octavo elemento"};
        ArrayAdapter<String> adapter = new ArrayAdapter<String>(
                this, android.R.layout.simple_list_item_1, items);
        list.setAdapter(adapter);
        list.setOnItemClickListener(this);
        list.setCacheColorHint(BG);
        LinearLayout.LayoutParams listLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        listLp.bottomMargin = dp(88);
        content.addView(list, listLp);

        // Floating glass navigation bar with the 4 main actions.
        LinearLayout glass = new LinearLayout(this);
        glass.setOrientation(LinearLayout.HORIZONTAL);
        glass.setGravity(Gravity.CENTER_VERTICAL);
        glass.setBackground(rounded(GLASS, 20, GLASS_STROKE, 1));
        glass.setElevation(dp(8));
        glass.setPadding(dp(8), dp(8), dp(8), dp(8));
        makeGlassButton(glass, ID_SAVE_NAV, "Guardar");
        makeGlassButton(glass, ID_READ_NAV, "Leer");
        makeGlassButton(glass, ID_NET_NAV, "Red");
        makeGlassButton(glass, ID_SERVICE_NAV, "Servicio");
        FrameLayout.LayoutParams glassLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        glassLp.gravity = Gravity.BOTTOM;
        glassLp.leftMargin = dp(16);
        glassLp.rightMargin = dp(16);
        glassLp.bottomMargin = dp(16);
        root.addView(glass, glassLp);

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
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        showSplash();
    }

    @Override
    public void onClick(View v) {
        int id = v.getId();
        if (id == ID_SAVE || id == ID_SAVE_NAV) {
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
        } else if (id == ID_READ || id == ID_READ_NAV) {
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
        } else if (id == ID_NET || id == ID_NET_NAV) {
            setStatus("Red: llamando a https://example.com/ ...");
            new Thread(new NetworkTask(this)).start();
        } else if (id == ID_SERVICE || id == ID_SERVICE_NAV) {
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
                str(java_dir / 'ShieldView.java'),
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

# Launcher icon: shield motif on a near-black rounded tile,
# generated with PIL at every mipmap density.
def shield_icon(size):
    from PIL import Image, ImageDraw
    img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    r = int(size * 0.16)
    draw.rounded_rectangle([0, 0, size - 1, size - 1], radius=r,
                           fill=(11, 11, 11, 255), outline=(38, 38, 38, 255),
                           width=max(1, size // 96))
    s = size / 192.0
    # Shield outline (same geometry as ShieldView.onDraw).
    pts = [(96 * s, 12 * s), (173 * s, 38 * s), (173 * s, 106 * s),
           (96 * s, 182 * s), (19 * s, 106 * s), (19 * s, 38 * s)]
    w = max(2, int(7 * s))
    draw.line(pts + [pts[0]], fill=(56, 163, 109, 255), width=w, joint='curve')
    # Check mark.
    check = [(61 * s, 96 * s), (86 * s, 123 * s), (134 * s, 69 * s)]
    draw.line(check, fill=(56, 163, 109, 255), width=max(2, int(9 * s)),
              joint='curve')
    return img

res_dir = args.output / 'res'
for density, size in (('mdpi', 48), ('hdpi', 72), ('xhdpi', 96),
                      ('xxhdpi', 144), ('xxxhdpi', 192)):
    d = res_dir / f'mipmap-{density}'
    d.mkdir(parents=True)
    shield_icon(size).save(d / 'ic_launcher.png')

compiled_res = args.output / 'compiled-res.zip'
subprocess.run([str(args.aapt2), 'compile', '--dir', str(res_dir),
                '-o', str(compiled_res)], check=True)

manifest = args.output / 'AndroidManifest.xml'
manifest.write_text(f'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.nexora.fixture">
<uses-sdk android:minSdkVersion="{args.min_sdk}" android:targetSdkVersion="35"/>
<uses-permission android:name="android.permission.INTERNET"/>
<application android:label="Nexora Real Fixture" android:icon="@mipmap/ic_launcher" android:hasCode="true" android:extractNativeLibs="true">
<activity android:name=".MainActivity" android:exported="true"><intent-filter>
<action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/>
</intent-filter></activity>
<service android:name=".FixtureService" android:exported="false"/>
</application></manifest>''')
subprocess.run([str(args.aapt2), 'link', '-o', str(args.output / 'resources.apk'),
                '--manifest', str(manifest), '-I', str(args.android_jar),
                '-R', str(compiled_res)], check=True)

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
print('Launcher icon built: mipmap ic_launcher 48/72/96/144/192')
