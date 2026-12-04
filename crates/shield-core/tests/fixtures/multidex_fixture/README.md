# Multidex fixture (round 6, analyst C)

Synthetic 3-DEX APKs for verifying that DEX obfuscation and DEX
hiding apply to **every** DEX unit, not only `classes.dex`.

- Package `dev.nexora.shield.multidex`, minSdk 26, targetSdk 34,
  default Application, launcher `.MainActivity`, no `.so`, no
  native methods, no reflection — eligible for the O1 lane.
- `classes.dex` (DEX 1): `MainActivity`, `Secrets` (4 string
  literals: `api.multidex.nexora.dev`, `multidex-fixture-token`,
  `shield-multidex-v1`, `hello-multidex`), `Calc` (branchy int
  methods: `clamp`, `maxOf`, `minOf`, `divSafe`).
- `classes2.dex` (DEX 2): `Maths` (`gcd`), `Text`, `Config`
  (literal `1.0-multidex`).
- `classes3.dex` (DEX 3): `User`, `Store`, `Greeter` (literal
  `Hello, `), `Version` (literal `2.0-multidex`).

The Smali sources are the round-5 universal fixture classes,
re-packaged to `dev.nexora.shield.multidex`. Every DEX carries
renamable symbols, at least one flattenable multi-block method
and at least one encodable string literal, so a per-DEX
obfuscation check can demand `renamed > 0`, `flattened > 0` and
`strings > 0` on each unit.

Three APKs are built by `build_multidex_fixture.py --force`:

- `multidex_fixture.apk` (primary): three member names are
  renamed in the copied sources before assembling, to dodge the
  O.1.3 gate's substring false positives — `Calc.mul` ->
  `multiply`, `User.age` -> `years`, `User.name` -> `fullName` —
  and `Greeter.greet` is restructured so its `"Hello, "` literal
  is loaded by a trivial `getGreeting()` getter instead of
  mid-block. This is the fixture the per-DEX obfuscation and
  packing tests run on.
- `multidex_fixture_gate_collision.apk` (gap demo): the original
  names, kept deliberately so the tests can pin the O.1.3 false
  positive (`guard_text_reference` matches a renamed MEMBER name
  as a plain substring of any manifest pool string, e.g. `mul`
  inside the package `dev.nexora.shield.multidex`). See
  `work/round6/analyst-C-obfuscation.md` (§GAP-3).
- `multidex_fixture_flow_string.apk` (gap demo): clean member
  names (no O.1.3 collision) but the original `Greeter.greet`,
  which loads `"Hello, "` mid-block together with `StringBuilder`
  calls. `transform_dex` fails closed on it with "flattened
  method lost original straight-line instructions" — flow
  flattening + string encoding cannot combine in one method
  whose encoded literal sits mid-block. See
  `work/round6/analyst-C-obfuscation.md` (§GAP-4).

Each DEX also carries a `fromChars([C)Ljava/lang/String;`
helper (`Secrets`, `Text`, `Greeter`): the inline string decoder
needs the `[C` type and the `String.<init>([C)V` reference to
already exist in the DEX (`decode_prerequisites`), so without
that helper no literal in the DEX can be encoded at all.

Rebuild: `python3 build_multidex_fixture.py --force` (needs the
pinned smali 3.0.9 jars and Temurin 21, same paths as the
round-5 universal fixture builder).

Used by `crates/shield-core/tests/multidex_obfuscation.rs`
(diagnostic `transform_dex`, fast) and
`crates/shield-core/tests/multidex_packing_e2e.rs` (gated full
`protect`, needs the executor environment).
