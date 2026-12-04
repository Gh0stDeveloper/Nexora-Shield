/* libfixture.c — trivial foreign native library for the universal fixture.
 *
 * This .so is NOT JNI for the app: no native methods in the DEX call it,
 * it registers nothing, and the app never loads it. It exists only so the
 * universal fixture carries a real foreign .so the protector must pass
 * through byte-identical (the O1 lane's .so-passthrough case).
 *
 * Compiled with the pinned NDK r27d (see build_universal_fixture.py):
 *   aarch64-linux-android26-clang -shared -fPIC -O2 -o libfixture.so fixture.c
 * Option B: no keys anywhere; the marker string is a plain version label.
 */
#include <stdint.h>

static const char kFixtureMarker[] = "fixture-native-v1";

__attribute__((visibility("default"))) int fixture_add(int a, int b) {
    return a + b;
}

__attribute__((visibility("default"))) int fixture_version(void) {
    return 1;
}

__attribute__((visibility("default"))) const char *fixture_marker(void) {
    return kFixtureMarker;
}
