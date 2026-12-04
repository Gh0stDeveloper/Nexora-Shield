/* libmultidex.c — trivial foreign native library for the multidex fixture.
 *
 * This .so is NOT JNI for the app: no native methods in the DEX call it,
 * it registers nothing, and the app never loads it. It exists only so the
 * multidex fixture carries a real foreign .so the protector must pass
 * through byte-identical (the round-5 .so-passthrough case, re-verified
 * here on a multi-DEX input with a custom Application).
 *
 * Compiled with the pinned NDK r27d (see build_multidex_fixture.py):
 *   aarch64-linux-android26-clang -shared -fPIC -O2 -o libmultidex.so fixture.c
 * Option B: no keys anywhere; the marker string is a plain version label.
 */
#include <stdint.h>

static const char kFixtureMarker[] = "multidex-native-v1";

__attribute__((visibility("default"))) int multidex_add(int a, int b) {
    return a + b;
}

__attribute__((visibility("default"))) int multidex_version(void) {
    return 1;
}

__attribute__((visibility("default"))) const char *multidex_marker(void) {
    return kFixtureMarker;
}
