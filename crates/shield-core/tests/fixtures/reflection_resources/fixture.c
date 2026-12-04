/* Foreign native library for the round-7 reflection/resources
 * fixture: a real AArch64 .so, foreign to the app (no DEX native
 * method calls it, it registers nothing, the app never loads it).
 * It exists so the protector must pass it through byte-identical
 * (the round-5 passthrough case, re-verified here on a 2-DEX
 * reflective input) and so the rename carve-out must prove it
 * unrelated (no JNI_OnLoad, no FindClass bytes, no DEX
 * loadLibrary). Same shape as the round-5/6 fixture.c files.
 */
int reflect_add(int a, int b) { return a + b; }
int reflect_version(void) { return 1; }
const char *reflect_marker = "reflect-native-v1";
