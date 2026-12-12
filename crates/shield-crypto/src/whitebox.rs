//! White-box AES-256 (round 11 Fase A, tarea 1).
//!
//! Chow-style construction: T-boxes + Ty tables + random input/output
//! encodings, generated from the key. The white-box encrypts and
//! decrypts exactly like standard AES-256 under the same key
//! (`encrypt_block`/`decrypt_block` are functionally identical to
//! AES-256; the module's tests pin this against FIPS-197 and against
//! an independent reference AES implementation in the test module).
//!
//! Intended use (wiring is worker A2's job, not this module's): wrap
//! and unwrap the per-DEX content key (32 bytes = two blocks) with
//! [`WhiteBoxTables::wrap_content_key_into`]/[`WhiteBoxTables::unwrap_content_key_into`].
//! The white-box never encrypts content: the AEAD stays
//! XChaCha20-Poly1305 and the `.dat` v2 format does not change.
//!
//! # Construction
//!
//! AES-256 has 14 rounds; rounds 1..13 end in MixColumns, round 14
//! does not. The state between rounds is held as the MixColumns
//! output *before* the round key is applied, so each round's T-box
//! folds in the previous round key and the SubBytes step:
//!
//! * rounds 1..13, position `p`: `T[r][p][x] = D(S(x' ^ k[r-1][p]))`
//!   where `x'` is `x` decoded through the previous round's output
//!   encoding (round 1 takes the raw state byte: there is no
//!   external input encoding, see below), `S` is the AES S-box, and
//!   `D` is a random invertible linear map over GF(2)^8, one per
//!   (round, row). ShiftRows is a fixed permutation of the T-box
//!   outputs.
//! * Ty tables implement MixColumns per column slot `j`:
//!   `Ty[r][j][x]` is the 32-bit column contribution of the
//!   MixColumns matrix column `j` applied to `D^-1(x)`; each output
//!   byte lane is re-encoded with that round's output map, so the
//!   XOR of the four Ty outputs is the next round's (encoded) state.
//!   The Ty tables are shared across the four columns of a round:
//!   the encodings are per (round, row), not per absolute position,
//!   exactly as in Chow et al.
//! * round 14: `T[14][p][x] = S(x' ^ k[13][p]) ^ k[14][dest(p)]` —
//!   the final round key is folded into the T-box at its ShiftRows
//!   destination, so no round key is ever stored, and the T-box
//!   output after ShiftRows is the ciphertext byte directly.
//! * Decryption is a separate, mirrored set of tables (inverse
//!   S-box, inverse MixColumns, round keys in reverse order, inverse
//!   ShiftRows); it is not the encryption tables run backwards. One
//!   subtlety: in the inverse cipher AddRoundKey comes *before*
//!   InvMixColumns, so the decrypt T-boxes fold the *equivalent*
//!   round keys `InvMixColumns(k[r])` (FIPS-197 §5.3.5, the
//!   equivalent inverse cipher), which moves the key step after
//!   InvMixColumns exactly as on the encrypt side. Folding the plain
//!   round keys there would compute a different cipher that still
//!   round-trips with itself — the identity-encoding test pins this.
//!
//! Encodings: the *internal* encodings are random invertible
//! GF(2)-linear maps, which commute with the XOR that combines Ty
//! outputs, so they cancel exactly between tables and never need a
//! runtime decode step outside the tables. Each T-box output is
//! encoded with a random map, each Ty table decodes it on input and
//! re-encodes its output lanes, and the next round's T-boxes decode
//! that — those are the construction's random input/output
//! encodings, regenerated per build.
//!
//! Deliberately, there are NO external input/output encodings on
//! the plaintext/ciphertext: this module must be functionally
//! identical to standard AES-256 (`encrypt_block(P) == AES(P)`),
//! and an external encoding would make it `Eout(AES(P))` instead —
//! a different cipher that merely round-trips with itself (caught
//! by the identity-encoding test during development: the tables
//! were correct, the external permutations made the whole thing a
//! different cipher). If a future caller wants data held encoded
//! across the boundary, it composes the encoding itself; the tables
//! stay pure AES.
//!
//! # Per-build diversification
//!
//! Every table (and every encoding) is generated from the key plus a
//! diversification seed. Two builds of the same protector must not
//! share tables: the caller supplies the seed through
//! [`WhiteBoxTables::generate_for_build`], which derives it as
//! `SHA-256("whitebox-diversify-v1" || application_id || build_id ||
//! build_constants)` — the same ingredients that feed
//! [`derive_content_root`](crate::key::derive_content_root)
//! (per-build constants + build identity). If the protector ever
//! reuses a `build_id` with identical constants, the tables repeat:
//! that is the caller's responsibility, and it is the same
//! responsibility the HKDF derivation already carries. The low-level
//! [`WhiteBoxTables::generate`] takes an arbitrary seed for tests
//! and for callers that already hold diversified material.
//!
//! # Honest limits (plan §3.3)
//!
//! White-box is not a proof. Chow's construction was broken by the
//! BGE attack (2004) and the DCA family extracts keys from
//! white-box implementations by observing traces. Random encodings
//! and per-build regeneration raise the cost of the attack; they do
//! not eliminate it. The unwrapped key also exists in memory,
//! briefly, when a unit is opened — with root and a memory dump at
//! the right moment it can still be extracted. What this module
//! guarantees is functional equivalence with AES-256, that no flat
//! key material is stored (tested), and that a corrupted table fails
//! closed with wrong output instead of the right plaintext (tested).
//! Red-team validation (worker A3) is still required before this
//! construction is trusted in production.
//!
//! H6 (Fase A, 2026-12-11 — design assertion, not code): the
//! white-box alone must never be presented as the defense against a
//! runtime memory dump with root. The tables, dumped, ARE the key
//! (they compute the same function as the key); the real mitigation
//! against extraction in runtime is Fase D — the hardware gate plus
//! RASP, which corrupts the key the moment instrumentation is
//! detected and refuses to derive without STRONG hardware evidence.
//! The white-box narrows the window (per unit, briefly, never a flat
//! key at rest); Fase D is what closes it.

use crate::key::BuildIdentity;
use crate::obfuscated::deobfuscate_seeded;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// White-box domain labels (Fase A H5): the table-generation and
/// diversification labels are domain-separation inputs to SHA-256,
/// so they must not appear in clear in the `.so`. Stored
/// seeded-obfuscated (see `obfuscated.rs`); the decoded bytes are
/// byte-identical to the old plaintext literals, so the tables for a
/// given key/seed are unchanged — pinned by
/// `tables_digest_pinned_for_known_key_and_seed`.
const WHITEBOX_TABLES_LABEL_OBFUSCATED: &[u8] = &[
    0xd3, 0x8c, 0x17, 0x35, 0x51, 0x03, 0xfe, 0x92, 0x73, 0x28, 0x0d, 0xdc, 0xd7, 0x97, 0x10, 0x87,
    0x28, 0x80,
];
const WHITEBOX_TABLES_LABEL_SEED: u64 = 0x5eed_0000_0000_0068;
const WHITEBOX_DIVERSIFY_LABEL_OBFUSCATED: &[u8] = &[
    0x42, 0x1b, 0x31, 0x43, 0xb7, 0x3f, 0x39, 0xb8, 0x32, 0xf3, 0xc6, 0x78, 0x71, 0x17, 0x12, 0xb9,
    0x7e, 0x30, 0xf9, 0xfd, 0xc1,
];
const WHITEBOX_DIVERSIFY_LABEL_SEED: u64 = 0x5eed_0000_0000_0069;

/// AES-256 round count (also the number of T-box rounds).
const N_ROUNDS: usize = 14;
/// Rounds that end in MixColumns (all but the last).
const N_MIX_ROUNDS: usize = 13;
/// Bytes in one AES block / state.
const BLOCK_LEN: usize = 16;

/// MixColumns matrix, row-major: `MIX[row][col]`.
const MIX: [[u8; 4]; 4] = [
    [0x02, 0x03, 0x01, 0x01],
    [0x01, 0x02, 0x03, 0x01],
    [0x01, 0x01, 0x02, 0x03],
    [0x03, 0x01, 0x01, 0x02],
];
/// Inverse MixColumns matrix, row-major.
const MIX_INV: [[u8; 4]; 4] = [
    [0x0e, 0x0b, 0x0d, 0x09],
    [0x09, 0x0e, 0x0b, 0x0d],
    [0x0d, 0x09, 0x0e, 0x0b],
    [0x0b, 0x0d, 0x09, 0x0e],
];

/// AES-256 white-box tables, generated from one key plus a
/// diversification seed. The key itself is never stored: only the
/// tables (and the external encodings) are kept, and the tables are
/// zeroized on drop.
///
/// The table layout is fixed and reported by
/// [`WhiteBoxTables::table_size_bytes`]: per direction, 14 rounds x
/// 16 positions x 256 bytes of T-boxes plus 13 rounds x 4 slots x
/// 256 x `u32` of Ty tables. No key, round key, or encoding key is
/// stored anywhere in the tables.
// `Clone` exists for the packer (protect time, on the
// developer machine) and tamper tests; the runtime never
// clones tables — it rebuilds them per open and wipes them
// (Grupo 3, M3).
#[derive(Clone)]
pub struct WhiteBoxTables {
    /// Encrypt T-boxes: `[round 0..14][position 0..16][input byte]`.
    enc_tboxes: Vec<u8>,
    /// Encrypt Ty tables: `[round 0..13][slot 0..4][input byte] -> u32`.
    enc_ty: Vec<u32>,
    /// Decrypt T-boxes, same layout as `enc_tboxes`.
    dec_tboxes: Vec<u8>,
    /// Decrypt Ty tables, same layout as `enc_ty`.
    dec_ty: Vec<u32>,
}

impl fmt::Debug for WhiteBoxTables {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WhiteBoxTables")
            .field("table_size_bytes", &self.table_size_bytes())
            .finish_non_exhaustive()
    }
}

impl WhiteBoxTables {
    /// Grupo 3 (M3): wipe every table byte in place, with
    /// volatile writes the compiler may not elide as dead
    /// stores (a plain `fill(0)` before drop is exactly the
    /// pattern optimizers remove). Callers wipe explicitly
    /// as soon as the unwrap the tables served is done;
    /// `Drop` calls this too, so no path keeps them.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize as _;
        // Slice zeroize fills in place; `Vec::zeroize` would
        // also truncate, leaving empty tables that panic on
        // any later (mistaken) use instead of failing closed.
        self.enc_tboxes.as_mut_slice().zeroize();
        self.enc_ty.as_mut_slice().zeroize();
        self.dec_tboxes.as_mut_slice().zeroize();
        self.dec_ty.as_mut_slice().zeroize();
    }
}

impl Drop for WhiteBoxTables {
    fn drop(&mut self) {
        // The tables are key-derived material: never leave
        // them in a freed allocation.
        self.wipe();
    }
}

impl WhiteBoxTables {
    /// Generate tables for `key`, diversified by an arbitrary seed.
    /// The same `(key, seed)` pair always generates identical tables;
    /// a different seed (or key) generates different tables.
    /// Prefer [`WhiteBoxTables::generate_for_build`] in production so
    /// the seed is bound to the build.
    #[must_use]
    pub fn generate(key: &[u8; 32], diversification_seed: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(deobfuscate_seeded(
            WHITEBOX_TABLES_LABEL_OBFUSCATED,
            WHITEBOX_TABLES_LABEL_SEED,
        ));
        hasher.update([0]);
        hasher.update((diversification_seed.len() as u64).to_le_bytes());
        hasher.update(diversification_seed);
        let seed: [u8; 32] = hasher.finalize().into();
        let mut rng = Prng::new(&seed);
        Self::generate_with_rng(key, &mut rng)
    }

    /// Generate tables for `key`, diversified per build from the
    /// build identity and the per-build constants — the same
    /// ingredients that feed `derive_content_root`. Two builds that
    /// differ in `build_id` or in `build_constants` get different
    /// tables; two builds with identical identity and constants get
    /// identical tables (see the module docs).
    #[must_use]
    pub fn generate_for_build(
        key: &[u8; 32],
        identity: &BuildIdentity,
        build_constants: &[u8],
    ) -> Self {
        Self::generate(key, &diversification_for_build(identity, build_constants))
    }

    /// AES-256 encryption of one block through the white-box tables.
    /// Functionally identical to standard AES-256 under the key the
    /// tables were generated from.
    #[must_use]
    pub fn encrypt_block(&self, plaintext: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut output = [0_u8; BLOCK_LEN];
        self.encrypt_block_into(plaintext, &mut output);
        output
    }

    /// AES-256 encryption of one block, writing straight into `out`
    /// (H2). The working state is the only copy of the block, held
    /// in a zeroizing buffer; the round outputs ping-pong between
    /// two zeroizing buffers, so no by-value copy of key-dependent
    /// state exists on this path, and the final T-box lookup writes
    /// straight into `out`.
    pub fn encrypt_block_into(&self, plaintext: &[u8; BLOCK_LEN], out: &mut [u8]) {
        // No external input encoding: the round-1 T-boxes take the
        // raw plaintext bytes, so the result is plain AES-256.
        let mut state = Zeroizing::new(*plaintext);
        let mut next = Zeroizing::new([0_u8; BLOCK_LEN]);
        for round in 0..N_MIX_ROUNDS {
            Self::mix_round_into(
                &state,
                round,
                &self.enc_tboxes,
                &self.enc_ty,
                shift_src,
                &mut next,
            );
            std::mem::swap(&mut *state, &mut *next);
        }
        for position in 0..BLOCK_LEN {
            // No external output encoding: the final T-box output
            // (with the last round key folded in) is the ciphertext.
            out[position] = self.enc_tboxes[(13 * BLOCK_LEN + shift_src(position)) * 256
                + usize::from(state[shift_src(position)])];
        }
    }

    /// AES-256 decryption of one block through the white-box tables.
    /// Functionally identical to standard AES-256 under the key the
    /// tables were generated from.
    #[must_use]
    pub fn decrypt_block(&self, ciphertext: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut output = [0_u8; BLOCK_LEN];
        self.decrypt_block_into(ciphertext, &mut output);
        output
    }

    /// AES-256 decryption of one block, writing straight into `out`
    /// (H2): same zeroizing working state as
    /// [`WhiteBoxTables::encrypt_block_into`]. The plaintext block
    /// — on the unwrap path, half of the unwrapped content key —
    /// is never returned by value; it lands only in `out`.
    pub fn decrypt_block_into(&self, ciphertext: &[u8; BLOCK_LEN], out: &mut [u8]) {
        let mut state = Zeroizing::new(*ciphertext);
        let mut next = Zeroizing::new([0_u8; BLOCK_LEN]);
        for round in 0..N_MIX_ROUNDS {
            Self::mix_round_into(
                &state,
                round,
                &self.dec_tboxes,
                &self.dec_ty,
                inv_shift_src,
                &mut next,
            );
            std::mem::swap(&mut *state, &mut *next);
        }
        for position in 0..BLOCK_LEN {
            // No external output encoding on the decrypt side either.
            out[position] = self.dec_tboxes[(13 * BLOCK_LEN + inv_shift_src(position)) * 256
                + usize::from(state[inv_shift_src(position)])];
        }
    }

    /// Wrap a 32-byte content key (two blocks) for storage, writing
    /// straight into `wrapped` (H2). The plaintext halves live
    /// only in a zeroizing working buffer, wiped between halves
    /// and on drop; the caller owns the wrapped bytes and the
    /// lifetime of the unwrapped key; see
    /// [`WhiteBoxTables::unwrap_content_key_into`].
    pub fn wrap_content_key_into(&self, content_key: &[u8; 32], wrapped: &mut [u8; 32]) {
        let mut block = Zeroizing::new([0_u8; BLOCK_LEN]);
        block.copy_from_slice(&content_key[..BLOCK_LEN]);
        self.encrypt_block_into(&block, &mut wrapped[..BLOCK_LEN]);
        block.zeroize();
        block.copy_from_slice(&content_key[BLOCK_LEN..]);
        self.encrypt_block_into(&block, &mut wrapped[BLOCK_LEN..]);
    }

    /// Unwrap a 32-byte content key wrapped by
    /// [`WhiteBoxTables::wrap_content_key_into`], writing straight
    /// into the caller's zeroizing buffer (H2). There is no
    /// by-value copy of the unwrapped key anywhere on this path:
    /// it exists only in `out`, which the caller drops (wiped)
    /// right after the one AEAD open it feeds. Never cache it,
    /// never log it, never hand it to Java, and never keep it
    /// alive past the unit it opens.
    pub fn unwrap_content_key_into(&self, wrapped: &[u8; 32], out: &mut Zeroizing<[u8; 32]>) {
        let mut block = Zeroizing::new([0_u8; BLOCK_LEN]);
        block.copy_from_slice(&wrapped[..BLOCK_LEN]);
        self.decrypt_block_into(&block, &mut out[..BLOCK_LEN]);
        block.zeroize();
        block.copy_from_slice(&wrapped[BLOCK_LEN..]);
        self.decrypt_block_into(&block, &mut out[BLOCK_LEN..]);
    }

    /// Total size of the tables, in bytes. Fixed for every key and
    /// seed (see the struct docs).
    #[must_use]
    pub fn table_size_bytes(&self) -> usize {
        self.enc_tboxes.len() + self.dec_tboxes.len() + (self.enc_ty.len() + self.dec_ty.len()) * 4
    }

    /// SHA-256 over the serialized table bytes, in field order
    /// (encrypt T-boxes, encrypt Ty words, decrypt T-boxes, decrypt
    /// Ty words). Two generations from the same `(key, seed)` have
    /// the same digest; a different key or seed gives a different
    /// digest, even though the cipher they implement is identical —
    /// the digest identifies the *tables*, not the cipher. Callers
    /// use it to pin that protector and runtime generated the same
    /// tables, and to record which tables a build used, without
    /// dumping 221,184 bytes into evidence.
    #[must_use]
    pub fn tables_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.enc_tboxes);
        for word in &self.enc_ty {
            hasher.update(word.to_le_bytes());
        }
        hasher.update(&self.dec_tboxes);
        for word in &self.dec_ty {
            hasher.update(word.to_le_bytes());
        }
        hasher.finalize().into()
    }

    /// One MixColumns round (encrypt or decrypt) through the given
    /// tables: T-box lookup, ShiftRows (via `shift`), Ty lookup and
    /// XOR per column. `shift` maps a post-ShiftRows position to the
    /// pre-ShiftRows position it reads. Writes straight into `out`
    /// (H2): no by-value copy of the round state exists on the
    /// wrap/unwrap path.
    fn mix_round_into(
        state: &[u8; BLOCK_LEN],
        round: usize,
        tboxes: &[u8],
        ty: &[u32],
        shift: fn(usize) -> usize,
        out: &mut [u8; BLOCK_LEN],
    ) {
        for column in 0..4 {
            let mut word = 0_u32;
            for slot in 0..4 {
                let position = slot + 4 * column;
                let t_out = tboxes[(round * BLOCK_LEN + shift(position)) * 256
                    + usize::from(state[shift(position)])];
                word ^= ty[(round * 4 + slot) * 256 + usize::from(t_out)];
            }
            out[4 * column..4 * column + 4].copy_from_slice(&word.to_le_bytes());
        }
    }

    fn generate_with_rng(key: &[u8; 32], rng: &mut Prng) -> Self {
        Self::generate_with_encodings(key, &sample_encodings(rng))
    }

    fn generate_with_encodings(key: &[u8; 32], enc: &TableEncodings) -> Self {
        // H1: the round keys, the equivalent round keys and the
        // decrypt round keys are key material that used to live as
        // plain stack locals for the whole generation — a window
        // that repeats on every table build. They are
        // `Zeroizing`-owned from creation, so the bytes are wiped
        // the moment this scope ends; no plain local ever holds
        // them. The tables themselves are the only thing that
        // survives (they contain no flat key material).
        let round_keys = key_expansion(key);
        let sbox = sbox_table();
        let inv_sbox = inv_sbox_table(&sbox);
        // Decrypt T-box keys: the first round folds the initial
        // round key as-is; the rest fold the *equivalent* round
        // keys (see `equivalent_round_keys`).
        let equiv_keys = equivalent_round_keys(&round_keys);
        let mut dec_keys = Zeroizing::new([[0_u8; BLOCK_LEN]; N_MIX_ROUNDS]);
        dec_keys[0] = round_keys[N_ROUNDS];
        for round in 1..N_MIX_ROUNDS {
            dec_keys[round] = equiv_keys[N_ROUNDS - round];
        }
        let d_enc_inv = invert_maps(&enc.d_enc);
        let out_enc_inv = invert_maps(&enc.out_enc);
        let d_dec_inv = invert_maps(&enc.d_dec);
        let out_dec_inv = invert_maps(&enc.out_dec);

        // T-boxes.
        let mut enc_tboxes = vec![0_u8; N_ROUNDS * BLOCK_LEN * 256];
        let mut dec_tboxes = vec![0_u8; N_ROUNDS * BLOCK_LEN * 256];
        for round in 0..N_MIX_ROUNDS {
            for position in 0..BLOCK_LEN {
                let row = position % 4;
                for input in 0u8..=u8::MAX {
                    let index = usize::from(input);
                    let enc_decoded = if round == 0 {
                        // No external input encoding: round 1 takes
                        // the raw state byte.
                        input
                    } else {
                        lin_apply(out_enc_inv[round - 1][row], input)
                    };
                    let enc_value = sbox[usize::from(enc_decoded ^ round_keys[round][position])];
                    enc_tboxes[(round * BLOCK_LEN + position) * 256 + index] =
                        lin_apply(enc.d_enc[round][row], enc_value);
                    let dec_decoded = if round == 0 {
                        // No external input encoding: round 1 takes
                        // the raw ciphertext byte.
                        input
                    } else {
                        lin_apply(out_dec_inv[round - 1][row], input)
                    };
                    let dec_value = inv_sbox[usize::from(dec_decoded ^ dec_keys[round][position])];
                    dec_tboxes[(round * BLOCK_LEN + position) * 256 + index] =
                        lin_apply(enc.d_dec[round][row], dec_value);
                }
            }
        }
        // Final rounds: no MixColumns, so no output encoding; the
        // last round key is folded into the T-box at the ShiftRows
        // destination, so no round key is stored anywhere.
        for position in 0..BLOCK_LEN {
            let row = position % 4;
            for input in 0u8..=u8::MAX {
                let index = usize::from(input);
                let enc_decoded = lin_apply(out_enc_inv[N_MIX_ROUNDS - 1][row], input);
                let enc_value = sbox[usize::from(enc_decoded ^ round_keys[N_MIX_ROUNDS][position])];
                enc_tboxes[(13 * BLOCK_LEN + position) * 256 + index] =
                    enc_value ^ round_keys[N_ROUNDS][shift_dest(position)];
                let dec_decoded = lin_apply(out_dec_inv[N_MIX_ROUNDS - 1][row], input);
                let dec_value = inv_sbox[usize::from(dec_decoded ^ equiv_keys[1][position])];
                dec_tboxes[(13 * BLOCK_LEN + position) * 256 + index] =
                    dec_value ^ round_keys[0][inv_shift_dest(position)];
            }
        }

        // Ty tables.
        let mut enc_ty = vec![0_u32; N_MIX_ROUNDS * 4 * 256];
        let mut dec_ty = vec![0_u32; N_MIX_ROUNDS * 4 * 256];
        for round in 0..N_MIX_ROUNDS {
            for slot in 0..4 {
                for input in 0u8..=u8::MAX {
                    let index = usize::from(input);
                    let enc_decoded = lin_apply(d_enc_inv[round][slot], input);
                    let mut enc_word = 0_u32;
                    let dec_decoded = lin_apply(d_dec_inv[round][slot], input);
                    let mut dec_word = 0_u32;
                    for lane in 0..4 {
                        let enc_lane = lin_apply(
                            enc.out_enc[round][lane],
                            gf_mul(MIX[lane][slot], enc_decoded),
                        );
                        enc_word |= u32::from(enc_lane) << (8 * lane);
                        let dec_lane = lin_apply(
                            enc.out_dec[round][lane],
                            gf_mul(MIX_INV[lane][slot], dec_decoded),
                        );
                        dec_word |= u32::from(dec_lane) << (8 * lane);
                    }
                    enc_ty[(round * 4 + slot) * 256 + index] = enc_word;
                    dec_ty[(round * 4 + slot) * 256 + index] = dec_word;
                }
            }
        }

        Self {
            enc_tboxes,
            enc_ty,
            dec_tboxes,
            dec_ty,
        }
    }
}

/// All encodings for one table generation: the internal GF(2)-linear
/// maps, per direction. Kept in one struct so tests can generate
/// tables with identity encodings and pin the T-box/Ty composition
/// against the reference AES without any encoding in the way.
#[derive(Clone, Copy)]
struct TableEncodings {
    d_enc: [[LinMap; 4]; N_MIX_ROUNDS],
    out_enc: [[LinMap; 4]; N_MIX_ROUNDS],
    d_dec: [[LinMap; 4]; N_MIX_ROUNDS],
    out_dec: [[LinMap; 4]; N_MIX_ROUNDS],
}

fn sample_encodings(rng: &mut Prng) -> TableEncodings {
    // Internal encodings: one random invertible GF(2)-linear map
    // per (round, row), per direction.
    let mut d_enc = [[LinMap::identity(); 4]; N_MIX_ROUNDS];
    let mut out_enc = [[LinMap::identity(); 4]; N_MIX_ROUNDS];
    let mut d_dec = [[LinMap::identity(); 4]; N_MIX_ROUNDS];
    let mut out_dec = [[LinMap::identity(); 4]; N_MIX_ROUNDS];
    for round in 0..N_MIX_ROUNDS {
        for row in 0..4 {
            d_enc[round][row] = random_lin_map(rng);
            out_enc[round][row] = random_lin_map(rng);
            d_dec[round][row] = random_lin_map(rng);
            out_dec[round][row] = random_lin_map(rng);
        }
    }
    TableEncodings {
        d_enc,
        out_enc,
        d_dec,
        out_dec,
    }
}

#[cfg(test)]
fn identity_encodings() -> TableEncodings {
    TableEncodings {
        d_enc: [[LinMap::identity(); 4]; N_MIX_ROUNDS],
        out_enc: [[LinMap::identity(); 4]; N_MIX_ROUNDS],
        d_dec: [[LinMap::identity(); 4]; N_MIX_ROUNDS],
        out_dec: [[LinMap::identity(); 4]; N_MIX_ROUNDS],
    }
}

/// Diversification seed for one build: SHA-256 over a domain label,
/// the build identity and the per-build constants. Documented in the
/// module docs; the same ingredients feed `derive_content_root`.
#[must_use]
pub fn diversification_for_build(identity: &BuildIdentity, build_constants: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(deobfuscate_seeded(
        WHITEBOX_DIVERSIFY_LABEL_OBFUSCATED,
        WHITEBOX_DIVERSIFY_LABEL_SEED,
    ));
    hasher.update([0]);
    hasher.update(identity.application_id.as_bytes());
    hasher.update([0]);
    hasher.update(identity.build_id.as_bytes());
    hasher.update([0]);
    hasher.update(build_constants);
    hasher.finalize().into()
}

/// `ShiftRows`: given a post-shift position `i = row + 4*col`, the
/// pre-shift position it reads: `row + 4*((col + row) % 4)`.
fn shift_src(i: usize) -> usize {
    let row = i % 4;
    let col = i / 4;
    row + 4 * ((col + row) % 4)
}

/// `ShiftRows` destination of a pre-shift position `p`.
fn shift_dest(p: usize) -> usize {
    let row = p % 4;
    let col = p / 4;
    row + 4 * ((col + 4 - row) % 4)
}

/// `InvShiftRows`: given a post-shift position `i`, the pre-shift
/// position it reads: `row + 4*((col - row) % 4)`.
fn inv_shift_src(i: usize) -> usize {
    let row = i % 4;
    let col = i / 4;
    row + 4 * ((col + 4 - row) % 4)
}

/// `InvShiftRows` destination of a pre-shift position `p`.
fn inv_shift_dest(p: usize) -> usize {
    let row = p % 4;
    let col = p / 4;
    row + 4 * ((col + row) % 4)
}

/// AES S-box, computed from the GF(2^8) inverse plus the standard
/// affine transform — no hardcoded table to mistype.
fn sbox_table() -> [u8; 256] {
    let mut table = [0_u8; 256];
    for input in 0u8..=u8::MAX {
        let inverse = gf_inv(input);
        let value = inverse
            ^ rotl8(inverse, 1)
            ^ rotl8(inverse, 2)
            ^ rotl8(inverse, 3)
            ^ rotl8(inverse, 4)
            ^ 0x63;
        table[usize::from(input)] = value;
    }
    table
}

fn inv_sbox_table(sbox: &[u8; 256]) -> [u8; 256] {
    let mut table = [0_u8; 256];
    for input in 0u8..=u8::MAX {
        table[usize::from(sbox[usize::from(input)])] = input;
    }
    table
}

/// AES-256 key expansion: 15 round keys of 16 bytes, in AES state
/// order (`round_keys[r][row + 4*col]` is byte `row` of word
/// `w[4*r + col]`, big-endian).
///
/// H1: the expanded schedule is returned in a `Zeroizing` buffer —
/// the words array and the round keys are zeroized from the moment
/// they are built, so the expansion never leaves a plain copy of
/// the schedule behind in the caller's frame. Callers must keep
/// the wrapper alive only while the tables are being built.
fn key_expansion(key: &[u8; 32]) -> Zeroizing<[[u8; BLOCK_LEN]; N_ROUNDS + 1]> {
    const RCON: [u32; 7] = [
        0x0100_0000,
        0x0200_0000,
        0x0400_0000,
        0x0800_0000,
        0x1000_0000,
        0x2000_0000,
        0x4000_0000,
    ];
    let sbox = sbox_table();
    let mut words = Zeroizing::new([0_u32; 60]);
    for i in 0..8 {
        words[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    for i in 8..60 {
        let mut temp = words[i - 1];
        if i % 8 == 0 {
            temp = sub_word(temp.rotate_left(8), &sbox) ^ RCON[i / 8 - 1];
        } else if i % 8 == 4 {
            temp = sub_word(temp, &sbox);
        }
        words[i] = words[i - 8] ^ temp;
    }
    let mut round_keys = Zeroizing::new([[0_u8; BLOCK_LEN]; N_ROUNDS + 1]);
    for round in 0..=N_ROUNDS {
        for column in 0..4 {
            let bytes = words[4 * round + column].to_be_bytes();
            for row in 0..4 {
                round_keys[round][row + 4 * column] = bytes[row];
            }
        }
    }
    round_keys
}

/// Round keys for the equivalent inverse cipher (FIPS-197 §5.3.5):
/// `equiv[r] = InvMixColumns(round_keys[r])`. InvMixColumns is
/// linear, so `InvMixColumns(x ^ k) = InvMixColumns(x) ^ equiv`,
/// which moves the AddRoundKey step to *after* InvMixColumns: the
/// decrypt T-boxes can then fold the key exactly as on the encrypt
/// side. `round_keys[0]` and `round_keys[14]` are left untouched —
/// the initial and final AddRoundKey steps have no InvMixColumns
/// next to them (the first decrypt T-box folds `round_keys[14]`
/// as-is, the final round folds `equiv[1]`).
///
/// H1: the equivalent schedule is built straight into a
/// `Zeroizing` buffer (one copy, from the already-zeroized round
/// keys) and wiped on drop, like the round keys themselves.
fn equivalent_round_keys(
    round_keys: &Zeroizing<[[u8; BLOCK_LEN]; N_ROUNDS + 1]>,
) -> Zeroizing<[[u8; BLOCK_LEN]; N_ROUNDS + 1]> {
    let mut equiv = Zeroizing::new(**round_keys);
    for round in 1..N_ROUNDS {
        for column in 0..4 {
            for row in 0..4 {
                let mut value = 0_u8;
                for k in 0..4 {
                    value ^= gf_mul(MIX_INV[row][k], round_keys[round][k + 4 * column]);
                }
                equiv[round][row + 4 * column] = value;
            }
        }
    }
    equiv
}

fn sub_word(word: u32, sbox: &[u8; 256]) -> u32 {
    let bytes = word.to_be_bytes();
    u32::from_be_bytes([
        sbox[usize::from(bytes[0])],
        sbox[usize::from(bytes[1])],
        sbox[usize::from(bytes[2])],
        sbox[usize::from(bytes[3])],
    ])
}

fn rotl8(value: u8, bits: u32) -> u8 {
    value.rotate_left(bits)
}

/// GF(2^8) multiplication with the AES polynomial `x^8 + x^4 + x^3
/// + x + 1` (`0x11b`, reduction constant `0x1b`).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0_u8;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80 != 0;
        a <<= 1;
        if high {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// GF(2^8) inverse via `a^254` (`0` maps to `0`).
fn gf_inv(value: u8) -> u8 {
    let mut result = 1_u8;
    for _ in 0..254 {
        result = gf_mul(result, value);
    }
    result
}

/// An invertible GF(2)-linear map on one byte: output bit `i` is the
/// parity of `rows[i] & input`. Linear maps commute with XOR, which
/// is what lets them sit between the T-boxes and the Ty tables.
#[derive(Clone, Copy, PartialEq, Eq)]
struct LinMap {
    rows: [u8; 8],
}

impl LinMap {
    const fn identity() -> Self {
        Self {
            rows: [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80],
        }
    }
}

fn lin_apply(map: LinMap, input: u8) -> u8 {
    let mut output = 0_u8;
    for (bit, row) in map.rows.iter().enumerate() {
        if (row & input).count_ones() % 2 == 1 {
            output |= 1_u8 << bit;
        }
    }
    output
}

/// Gauss-Jordan inversion over GF(2); `None` when the map is singular.
fn lin_invert(map: LinMap) -> Option<LinMap> {
    // Augmented rows: low 8 bits are the map row, high 8 bits the
    // identity row.
    let mut matrix = [0_u16; 8];
    for (i, row) in map.rows.iter().enumerate() {
        matrix[i] = u16::from(*row) | (1_u16 << (8 + i));
    }
    for column in 0..8 {
        let pivot = (column..8).find(|row| matrix[*row] & (1_u16 << column) != 0)?;
        matrix.swap(column, pivot);
        for row in 0..8 {
            if row != column && matrix[row] & (1_u16 << column) != 0 {
                matrix[row] ^= matrix[column];
            }
        }
    }
    let mut rows = [0_u8; 8];
    for (i, row) in matrix.iter().enumerate() {
        rows[i] = (row >> 8) as u8;
    }
    Some(LinMap { rows })
}

fn invert_maps(maps: &[[LinMap; 4]; N_MIX_ROUNDS]) -> [[LinMap; 4]; N_MIX_ROUNDS] {
    let mut inverted = [[LinMap::identity(); 4]; N_MIX_ROUNDS];
    for round in 0..N_MIX_ROUNDS {
        for row in 0..4 {
            // Generation only ever inverts maps it just sampled as
            // invertible; a failure here is a generator bug.
            inverted[round][row] = lin_invert(maps[round][row]).unwrap_or_else(LinMap::identity);
        }
    }
    inverted
}

/// Deterministic PRNG (SplitMix64 seeding + xoshiro256**): table
/// generation must be reproducible for a given `(key, seed)` and
/// must need no OS randomness, so the protector build stays
/// deterministic.
struct Prng {
    state: [u64; 4],
}

impl Prng {
    fn new(seed: &[u8; 32]) -> Self {
        let mut first = [0_u8; 8];
        first.copy_from_slice(&seed[..8]);
        let mut z = u64::from_le_bytes(first);
        let mut state = [0_u64; 4];
        for slot in &mut state {
            z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut x = z;
            x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^= x >> 31;
            *slot = x;
        }
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let result = self.state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.state[1] << 17;
        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);
        result
    }
}

fn random_lin_map(rng: &mut Prng) -> LinMap {
    loop {
        let mut rows = [0_u8; 8];
        for row in &mut rows {
            // Masked to one byte by construction; the allow documents
            // the bound instead of hiding a real truncation.
            #[allow(clippy::cast_possible_truncation)]
            let byte = (rng.next_u64() & 0xff) as u8;
            *row = byte;
        }
        let candidate = LinMap { rows };
        if lin_invert(candidate).is_some() {
            return candidate;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
    use super::*;
    use crate::key::hex_lower;

    fn hex_decode(hex: &str) -> Vec<u8> {
        let hex = hex.as_bytes();
        let nibble = |b: u8| -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => panic!("invalid hex digit"),
            }
        };
        (0..hex.len())
            .step_by(2)
            .map(|i| (nibble(hex[i]) << 4) | nibble(hex[i + 1]))
            .collect()
    }

    fn block(hex: &str) -> [u8; 16] {
        hex_decode(hex).try_into().expect("16-byte block")
    }

    fn key256(hex: &str) -> [u8; 32] {
        hex_decode(hex).try_into().expect("32-byte key")
    }

    fn test_identity() -> BuildIdentity {
        BuildIdentity::new("com.example.app", "build-1").expect("identity")
    }

    // --- Independent reference AES-256 (textbook, no tables) --------

    fn ref_add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
        for i in 0..16 {
            state[i] ^= round_key[i];
        }
    }

    fn ref_sub_bytes(state: &mut [u8; 16], sbox: &[u8; 256]) {
        for byte in state.iter_mut() {
            *byte = sbox[usize::from(*byte)];
        }
    }

    fn ref_inv_sub_bytes(state: &mut [u8; 16], inv_sbox: &[u8; 256]) {
        for byte in state.iter_mut() {
            *byte = inv_sbox[usize::from(*byte)];
        }
    }

    fn ref_shift_rows(state: &mut [u8; 16]) {
        let old = *state;
        for i in 0..16 {
            state[i] = old[shift_src(i)];
        }
    }

    fn ref_inv_shift_rows(state: &mut [u8; 16]) {
        let old = *state;
        for i in 0..16 {
            state[i] = old[inv_shift_src(i)];
        }
    }

    fn ref_mix_columns(state: &mut [u8; 16], matrix: &[[u8; 4]; 4]) {
        let old = *state;
        for column in 0..4 {
            for row in 0..4 {
                let mut value = 0_u8;
                for k in 0..4 {
                    value ^= gf_mul(matrix[row][k], old[k + 4 * column]);
                }
                state[row + 4 * column] = value;
            }
        }
    }

    fn ref_encrypt(key: &[u8; 32], plaintext: &[u8; 16]) -> [u8; 16] {
        let round_keys = key_expansion(key);
        let sbox = sbox_table();
        let mut state = *plaintext;
        ref_add_round_key(&mut state, &round_keys[0]);
        for round_key in &round_keys[1..14] {
            ref_sub_bytes(&mut state, &sbox);
            ref_shift_rows(&mut state);
            ref_mix_columns(&mut state, &MIX);
            ref_add_round_key(&mut state, round_key);
        }
        ref_sub_bytes(&mut state, &sbox);
        ref_shift_rows(&mut state);
        ref_add_round_key(&mut state, &round_keys[14]);
        state
    }

    fn ref_decrypt(key: &[u8; 32], ciphertext: &[u8; 16]) -> [u8; 16] {
        let round_keys = key_expansion(key);
        let sbox = sbox_table();
        let inv_sbox = inv_sbox_table(&sbox);
        let mut state = *ciphertext;
        ref_add_round_key(&mut state, &round_keys[14]);
        for round_key in round_keys[1..14].iter().rev() {
            ref_inv_shift_rows(&mut state);
            ref_inv_sub_bytes(&mut state, &inv_sbox);
            ref_add_round_key(&mut state, round_key);
            ref_mix_columns(&mut state, &MIX_INV);
        }
        ref_inv_shift_rows(&mut state);
        ref_inv_sub_bytes(&mut state, &inv_sbox);
        ref_add_round_key(&mut state, &round_keys[0]);
        state
    }

    /// Tiny deterministic PRNG for test vectors (xorshift64*).
    struct TestRng(u64);

    impl TestRng {
        fn next_u64(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn block(&mut self) -> [u8; 16] {
            let mut out = [0_u8; 16];
            out[..8].copy_from_slice(&self.next_u64().to_le_bytes());
            out[8..].copy_from_slice(&self.next_u64().to_le_bytes());
            out
        }

        fn key(&mut self) -> [u8; 32] {
            let mut out = [0_u8; 32];
            for chunk in out.chunks_mut(8) {
                chunk.copy_from_slice(&self.next_u64().to_le_bytes());
            }
            out
        }
    }

    #[test]
    fn fips197_vector_encrypt_and_decrypt() {
        // FIPS-197 Appendix C.3 (AES-256).
        let key = key256("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let plaintext = block("00112233445566778899aabbccddeeff");
        let expected = block("8ea2b7ca516745bfeafc49904b496089");
        let tables = WhiteBoxTables::generate(&key, b"fips-197");
        assert_eq!(tables.encrypt_block(&plaintext), expected);
        assert_eq!(tables.decrypt_block(&expected), plaintext);
        // The reference AES agrees with FIPS-197 too, so the
        // white-box is pinned to the standard, not to itself.
        assert_eq!(ref_encrypt(&key, &plaintext), expected);
        assert_eq!(ref_decrypt(&key, &expected), plaintext);
    }

    #[test]
    fn sp800_38a_vectors() {
        // NIST SP 800-38A, F.1.5/F.1.6 (ECB-AES256, first three
        // blocks). The key's tail is `...a30914dff4` — the commonly
        // mis-copied `...a3097fb` is 61 hex chars, not a 256-bit key.
        let key = key256("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let vectors = [
            (
                "6bc1bee22e409f96e93d7e117393172a",
                "f3eed1bdb5d2a03c064b5a7e3db181f8",
            ),
            (
                "ae2d8a571e03ac9c9eb76fac45af8e51",
                "591ccb10d410ed26dc5ba74a31362870",
            ),
            (
                "30c81c46a35ce411e5fbc1191a0a52ef",
                "b6ed21b99ca6f4f9f153e7b1beafed1d",
            ),
        ];
        let tables = WhiteBoxTables::generate(&key, b"sp800-38a");
        for (plaintext, expected) in vectors {
            let plaintext = block(plaintext);
            let expected = block(expected);
            assert_eq!(tables.encrypt_block(&plaintext), expected);
            assert_eq!(tables.decrypt_block(&expected), plaintext);
            assert_eq!(ref_encrypt(&key, &plaintext), expected);
            assert_eq!(ref_decrypt(&key, &expected), plaintext);
        }
    }

    #[test]
    fn whitebox_matches_reference_aes_for_several_keys() {
        let keys: [[u8; 32]; 4] = [
            [0_u8; 32],
            key256("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            [0x5a_u8; 32],
            key256("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
        ];
        let plaintexts: [[u8; 16]; 4] = [
            [0_u8; 16],
            block("00112233445566778899aabbccddeeff"),
            [0xff_u8; 16],
            block("6bc1bee22e409f96e93d7e117393172a"),
        ];
        for key in keys {
            let tables = WhiteBoxTables::generate(&key, b"cross-check");
            for plaintext in plaintexts {
                let ciphertext = tables.encrypt_block(&plaintext);
                assert_eq!(ciphertext, ref_encrypt(&key, &plaintext));
                assert_eq!(tables.decrypt_block(&ciphertext), plaintext);
                assert_eq!(
                    tables.decrypt_block(&ciphertext),
                    ref_decrypt(&key, &ciphertext)
                );
                assert_eq!(
                    tables.encrypt_block(&ref_decrypt(&key, &ciphertext)),
                    ciphertext
                );
            }
        }
    }

    #[test]
    fn round_trip_random_plaintexts_and_keys() {
        let mut rng = TestRng(0x1234_5678_9abc_def0);
        for _ in 0..32 {
            let key = rng.key();
            let tables = WhiteBoxTables::generate(&key, b"round-trip");
            for _ in 0..8 {
                let plaintext = rng.block();
                let ciphertext = tables.encrypt_block(&plaintext);
                assert_ne!(ciphertext, plaintext, "white-box must not be the identity");
                assert_eq!(tables.decrypt_block(&ciphertext), plaintext);
                assert_eq!(ref_encrypt(&key, &plaintext), ciphertext);
            }
        }
    }

    #[test]
    fn tamper_tbox_entry_breaks_encrypt_and_decrypt() {
        let key = key256("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let plaintext = block("00112233445566778899aabbccddeeff");
        let tables = WhiteBoxTables::generate(&key, b"tamper");
        let ciphertext = tables.encrypt_block(&plaintext);

        // Corrupt exactly the encrypt T-box entry this plaintext
        // hits in round 1, position 0: the input is the raw
        // plaintext byte (no external input encoding).
        let mut tampered = tables.clone();
        let hit = usize::from(plaintext[0]);
        tampered.enc_tboxes[hit] ^= 0xff;
        assert_ne!(tampered.encrypt_block(&plaintext), ciphertext);
        assert_ne!(
            tampered.decrypt_block(&tampered.encrypt_block(&plaintext)),
            plaintext,
            "tampered encrypt must not round-trip to the plaintext"
        );

        // Corrupt exactly the decrypt T-box entry this ciphertext
        // hits in round 1, position 0 (input is the raw ciphertext
        // byte), and decrypting the genuine ciphertext must no
        // longer yield the plaintext.
        let mut tampered_dec = tables.clone();
        let hit_dec = usize::from(ciphertext[0]);
        tampered_dec.dec_tboxes[hit_dec] ^= 0xff;
        let wrong = tampered_dec.decrypt_block(&ciphertext);
        assert_ne!(wrong, plaintext);
        assert_ne!(wrong, key[..16], "tampering must not reveal key bytes");
    }

    #[test]
    fn tamper_ty_entry_breaks_encrypt_and_decrypt() {
        let key = key256("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let plaintext = block("00112233445566778899aabbccddeeff");
        let tables = WhiteBoxTables::generate(&key, b"tamper-ty");
        let ciphertext = tables.encrypt_block(&plaintext);

        // The Ty entry round 1, slot 0 reads the T-box output at
        // position `shift_src(0)` = 0; corrupt exactly that entry.
        let t_out = tables.enc_tboxes[usize::from(plaintext[0])];
        let mut tampered = tables.clone();
        tampered.enc_ty[usize::from(t_out)] ^= 0xffff_ffff;
        assert_ne!(tampered.encrypt_block(&plaintext), ciphertext);

        // Same for the decrypt Ty table: the entry reads the
        // decrypt T-box output at position `inv_shift_src(0)` = 0.
        let d_out = tables.dec_tboxes[usize::from(ciphertext[0])];
        let mut tampered_dec = tables.clone();
        tampered_dec.dec_ty[usize::from(d_out)] ^= 0xffff_ffff;
        assert_ne!(tampered_dec.decrypt_block(&ciphertext), plaintext);
    }

    #[test]
    fn different_keys_give_different_tables_and_ciphertexts() {
        let plaintext = block("00112233445566778899aabbccddeeff");
        let key_a = [0x11_u8; 32];
        let mut key_b = [0x11_u8; 32];
        key_b[31] ^= 0x01;
        let tables_a = WhiteBoxTables::generate(&key_a, b"key-sensitivity");
        let tables_b = WhiteBoxTables::generate(&key_b, b"key-sensitivity");
        assert_ne!(tables_a.enc_tboxes, tables_b.enc_tboxes);
        assert_ne!(tables_a.dec_tboxes, tables_b.dec_tboxes);
        // The Ty tables carry no key material — only the MixColumns
        // coefficients plus the encodings — so with the same seed
        // they are identical across keys, and the key lives in the
        // T-boxes alone. (Across seeds they differ; see
        // `diversification_changes_tables_but_not_the_cipher`.)
        assert_eq!(tables_a.enc_ty, tables_b.enc_ty);
        assert_eq!(tables_a.dec_ty, tables_b.dec_ty);
        assert_ne!(
            tables_a.encrypt_block(&plaintext),
            tables_b.encrypt_block(&plaintext)
        );
    }

    #[test]
    fn diversification_changes_tables_but_not_the_cipher() {
        let key = [0x22_u8; 32];
        let plaintext = block("00112233445566778899aabbccddeeff");
        let tables_a = WhiteBoxTables::generate(&key, b"seed-a");
        let tables_b = WhiteBoxTables::generate(&key, b"seed-b");
        assert_ne!(tables_a.enc_tboxes, tables_b.enc_tboxes);
        assert_ne!(tables_a.enc_ty, tables_b.enc_ty);
        // Same key, different tables: the cipher is unchanged.
        assert_eq!(
            tables_a.encrypt_block(&plaintext),
            tables_b.encrypt_block(&plaintext)
        );
        assert_eq!(
            tables_a.decrypt_block(&tables_b.encrypt_block(&plaintext)),
            plaintext
        );
        // Same key and seed reproduce identical tables.
        let tables_a_again = WhiteBoxTables::generate(&key, b"seed-a");
        assert_eq!(tables_a.enc_tboxes, tables_a_again.enc_tboxes);
        assert_eq!(tables_a.enc_ty, tables_a_again.enc_ty);
        assert_eq!(tables_a.dec_tboxes, tables_a_again.dec_tboxes);
        assert_eq!(tables_a.dec_ty, tables_a_again.dec_ty);
    }

    #[test]
    fn generate_for_build_differs_across_builds() {
        let key = [0x33_u8; 32];
        let identity_a = test_identity();
        let identity_b = BuildIdentity::new("com.example.app", "build-2").expect("identity");
        let constants = b"per-build constants, build 1";
        let tables_a = WhiteBoxTables::generate_for_build(&key, &identity_a, constants);
        let tables_b = WhiteBoxTables::generate_for_build(&key, &identity_b, constants);
        assert_ne!(tables_a.enc_tboxes, tables_b.enc_tboxes);
        // Different constants, same identity: also different.
        let tables_c =
            WhiteBoxTables::generate_for_build(&key, &identity_a, b"per-build constants, build 2");
        assert_ne!(tables_a.enc_tboxes, tables_c.enc_tboxes);
        // Same build: identical, and the cipher still matches AES.
        let tables_a_again = WhiteBoxTables::generate_for_build(&key, &identity_a, constants);
        assert_eq!(tables_a.enc_tboxes, tables_a_again.enc_tboxes);
        let plaintext = block("00112233445566778899aabbccddeeff");
        assert_eq!(
            tables_a.encrypt_block(&plaintext),
            ref_encrypt(&key, &plaintext)
        );
        // The diversification seed is deterministic.
        assert_eq!(
            diversification_for_build(&identity_a, constants),
            diversification_for_build(&identity_a, constants)
        );
        assert_ne!(
            diversification_for_build(&identity_a, constants),
            diversification_for_build(&identity_b, constants)
        );
    }

    #[test]
    fn key_never_appears_contiguously_in_tables() {
        let key = key256("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let tables = WhiteBoxTables::generate(&key, b"no-flat-key");
        let mut blob = Vec::with_capacity(tables.table_size_bytes());
        blob.extend_from_slice(&tables.enc_tboxes);
        blob.extend_from_slice(&tables.dec_tboxes);
        for word in tables.enc_ty.iter().chain(tables.dec_ty.iter()) {
            blob.extend_from_slice(&word.to_le_bytes());
        }
        assert_eq!(blob.len(), tables.table_size_bytes());
        assert!(
            !blob.windows(key.len()).any(|window| window == key),
            "generated tables contain the key as a contiguous byte string"
        );
        // The reversed key must not appear either.
        let reversed: Vec<u8> = key.iter().rev().copied().collect();
        assert!(
            !blob
                .windows(reversed.len())
                .any(|window| window == reversed.as_slice()),
            "generated tables contain the reversed key as a contiguous byte string"
        );
    }

    #[test]
    fn wrap_unwrap_content_key_round_trip() {
        let key = [0x44_u8; 32];
        let tables = WhiteBoxTables::generate(&key, b"wrap");
        let mut rng = TestRng(0xdead_beef_cafe_f00d);
        for _ in 0..16 {
            let content_key = rng.key();
            let mut wrapped = [0_u8; 32];
            tables.wrap_content_key_into(&content_key, &mut wrapped);
            assert_ne!(wrapped, content_key);
            // H2: the unwrap writes only into the caller's
            // zeroizing buffer — there is no by-value copy of the
            // unwrapped key to compare against.
            let mut unwrapped = Zeroizing::new([0_u8; 32]);
            tables.unwrap_content_key_into(&wrapped, &mut unwrapped);
            assert_eq!(*unwrapped, content_key);
            // Wrapping is plain AES-256-ECB over the two halves
            // under the white-box key (the wrap is the white-box
            // cipher itself, not a second construction).
            let mut expected = [0_u8; 32];
            expected[..16]
                .copy_from_slice(&ref_encrypt(&key, &content_key[..16].try_into().unwrap()));
            expected[16..]
                .copy_from_slice(&ref_encrypt(&key, &content_key[16..].try_into().unwrap()));
            assert_eq!(wrapped, expected);
        }
    }

    #[test]
    fn tables_digest_pinned_for_known_key_and_seed() {
        // H1 regression pin: the zeroization refactor must not
        // change the tables. The digest below was recorded from
        // the pre-change code (2026-12-10, before H1–H3) for this
        // fixed key and seed; if generation changes by even one
        // table byte, this fails. The encrypt pin ties the same
        // tables to the AES vectors.
        let tables = WhiteBoxTables::generate(&[0x42_u8; 32], b"h1h2h3-pin");
        assert_eq!(
            hex_lower(&tables.tables_digest()),
            "4ab6e24564e3ba203e54723b31e767b7e74a2b13ca73d133e00cb37abda44633"
        );
        let plaintext = block("00112233445566778899aabbccddeeff");
        assert_eq!(
            hex_lower(&tables.encrypt_block(&plaintext)),
            "8883c7cc754bd321faf5fa78ea4da7e3"
        );
    }

    #[test]
    fn key_material_arrays_zeroize() {
        // H1: the round-key and equivalent-key arrays are
        // `Zeroizing`-owned from creation. This pins the
        // mechanism on the exact types the generation path uses:
        // dropping (or explicitly zeroizing) the wrapper wipes
        // every byte. The ownership itself is structural —
        // `key_expansion` returns `Zeroizing`, and
        // `generate_with_encodings` keeps the three arrays in
        // `Zeroizing` locals that drop at the end of the scope —
        // so no plain local ever holds the material. (What a test
        // cannot observe from safe Rust is the bytes of a dead
        // stack slot after the drop; the guarantee is the
        // `Zeroizing` ownership, which the type system enforces:
        // the arrays have no other owner to leak through.)
        let mut round_keys = key_expansion(&[0x42_u8; 32]);
        assert!(round_keys.iter().flatten().any(|b| *b != 0));
        let mut equiv_keys = equivalent_round_keys(&round_keys);
        assert!(equiv_keys.iter().flatten().any(|b| *b != 0));
        round_keys.zeroize();
        assert!(round_keys.iter().flatten().all(|b| *b == 0));
        equiv_keys.zeroize();
        assert!(equiv_keys.iter().flatten().all(|b| *b == 0));
        // The working block type used on the wrap/unwrap path
        // wipes the same way.
        let mut block = Zeroizing::new([0x99_u8; BLOCK_LEN]);
        block.zeroize();
        assert!(block.iter().all(|b| *b == 0));
    }

    #[test]
    fn table_size_is_fixed_and_reported() {
        let tables = WhiteBoxTables::generate(&[0x55_u8; 32], b"size");
        // Per direction: 14*16*256 T-box bytes + 13*4*256 Ty u32s.
        let expected = 2 * (14 * 16 * 256) + 2 * (13 * 4 * 256 * 4);
        assert_eq!(tables.table_size_bytes(), expected);
        assert_eq!(tables.table_size_bytes(), 221_184);
    }

    #[test]
    fn tables_digest_identifies_the_tables_not_the_cipher() {
        let key = [0x55_u8; 32];
        let tables_a = WhiteBoxTables::generate(&key, b"seed-a");
        let tables_a_again = WhiteBoxTables::generate(&key, b"seed-a");
        let tables_b = WhiteBoxTables::generate(&key, b"seed-b");
        assert_eq!(tables_a.tables_digest(), tables_a_again.tables_digest());
        assert_ne!(tables_a.tables_digest(), tables_b.tables_digest());
        // A different key also gives a different digest.
        let tables_other_key = WhiteBoxTables::generate(&[0x56_u8; 32], b"seed-a");
        assert_ne!(tables_a.tables_digest(), tables_other_key.tables_digest());
        // The digest is a SHA-256 (32 bytes, non-trivial).
        assert_eq!(tables_a.tables_digest().len(), 32);
        assert!(tables_a.tables_digest().iter().any(|b| *b != 0));
    }

    #[test]
    fn benchmark_reports_timing() {
        // Rough measurement for the report (not a performance gate):
        // 10k blocks each way on the host, printed for `--nocapture`.
        let key = [0x66_u8; 32];
        let tables = WhiteBoxTables::generate(&key, b"bench");
        let plaintext = block("00112233445566778899aabbccddeeff");
        let ciphertext = tables.encrypt_block(&plaintext);
        let iterations = 10_000_u32;
        let start = std::time::Instant::now();
        let mut sink = [0_u8; 16];
        for _ in 0..iterations {
            sink = tables.encrypt_block(&plaintext);
        }
        let encrypt_elapsed = start.elapsed();
        let start = std::time::Instant::now();
        for _ in 0..iterations {
            sink = tables.decrypt_block(&ciphertext);
        }
        let decrypt_elapsed = start.elapsed();
        assert_eq!(sink, plaintext);
        eprintln!(
            "whitebox bench: table_size={} B, encrypt={} ns/block, decrypt={} ns/block ({} blocks each, host build)",
            tables.table_size_bytes(),
            encrypt_elapsed.as_nanos() / u128::from(iterations),
            decrypt_elapsed.as_nanos() / u128::from(iterations),
            iterations
        );
        // Sanity only: the white-box must stay in the microsecond
        // range per block on the host; anything slower would be a
        // construction bug, not a tradeoff.
        assert!(encrypt_elapsed.as_nanos() / u128::from(iterations) < 100_000);
        assert!(decrypt_elapsed.as_nanos() / u128::from(iterations) < 100_000);
    }

    #[test]
    fn debug_does_not_leak_tables_or_key() {
        let tables = WhiteBoxTables::generate(&[0x77_u8; 32], b"debug");
        let rendered = format!("{tables:?}");
        assert!(rendered.contains("table_size_bytes"));
        // No table byte content is printed (only the size).
        assert!(rendered.len() < 200);
        // The hex of the key must not appear in the debug output.
        assert!(!rendered.contains(&hex_lower(&[0x77_u8; 32])));
    }

    #[test]
    fn identity_encodings_match_reference_aes() {
        // With identity encodings the tables are plain T-boxes + Ty
        // tables: this pins the composition itself against the
        // reference AES, with no encoding in the way.
        let keys: [[u8; 32]; 3] = [
            [0_u8; 32],
            key256("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            [0x5a_u8; 32],
        ];
        let plaintexts: [[u8; 16]; 3] = [
            [0_u8; 16],
            block("00112233445566778899aabbccddeeff"),
            [0xff_u8; 16],
        ];
        for key in keys {
            let tables = WhiteBoxTables::generate_with_encodings(&key, &identity_encodings());
            for plaintext in plaintexts {
                assert_eq!(
                    tables.encrypt_block(&plaintext),
                    ref_encrypt(&key, &plaintext)
                );
                assert_eq!(
                    tables.decrypt_block(&ref_encrypt(&key, &plaintext)),
                    plaintext
                );
            }
        }
    }

    /// Round 11 Fase A, tarea 3 (red-team A3): DCA-style trace
    /// attack on the decrypt path, with EXACT table-index traces.
    ///
    /// Threat model simulated: the attacker observes, for each
    /// `decrypt_block` call, the exact index of every Ty-table
    /// lookup in round 1 — i.e. the T-box output byte — but does
    /// NOT have the table contents (no memory dump) and does not
    /// know the random linear encodings. Round 1 of decrypt takes
    /// the raw ciphertext byte as the T-box input (no external
    /// input encoding), so for T-box position `q` the observed Ty
    /// index is `t = D(S^-1(ct[q] ^ rk14[q]))` with `D` an unknown
    /// invertible GF(2)-linear map and `rk14[q]` the unknown last
    /// round-key byte. For each guessed `k'`, the predicted
    /// intermediate `v = S^-1(ct[q] ^ k')` must be related to the
    /// observed `t` by ONE linear map for all traces; the correct
    /// guess admits such a map, a wrong guess does not (the
    /// relation is `D . S^-1 . xor . S`, highly nonlinear).
    ///
    /// This test runs the attack end to end and asserts it
    /// recovers all 16 bytes of round key 14. It does NOT recover
    /// the full 32-byte wrapping key: round 1 is the only decrypt
    /// round whose T-box input is unencoded, and AES-256 needs 8
    /// consecutive schedule words to invert to the master key, so
    /// `rk14` alone does not yield it. What the test proves is
    /// that the trace channel leaks round-key material with few
    /// traces and trivial compute — the residual risk is real
    /// (see TEST_LOG, Fase A tarea 3), and the mitigation is
    /// keeping exact traces out of reach (Phase D: hardware
    /// gating + RASP), not the tables themselves.
    ///
    /// Honest scope note: this harness simulates exact traces on
    /// the host. No emulator, device, power/EM trace, or cache
    /// side channel was available here, so the granularity an
    /// attacker can actually observe on a phone (cache line, not
    /// exact index) is NOT demonstrated — only that IF exact
    /// indices are observed, the key bytes fall out. Also the
    /// unwrap input is fixed per unit (the wrapped key in the
    /// `.dat` header, 2 blocks), so a passive attacker without
    /// input control gets only a handful of distinct traces; the
    /// chosen-input variant needs root + a repacked `.dat`, at
    /// which point a memory dump of the 221,184 B tables is
    /// strictly easier (the tables ARE key-equivalent: whoever
    /// holds them unwraps directly, no cryptanalysis needed).
    #[test]
    fn a3_redteam_exact_trace_recovers_decrypt_round_key_14() {
        const TRACES: usize = 40;
        let mut rng = TestRng(0xa33d_7e4a_0000_0001);
        let key = rng.key();
        let tables = WhiteBoxTables::generate(&key, b"a3-redteam");
        let round_keys = key_expansion(&key);
        let expected_rk14 = round_keys[N_ROUNDS];
        let inv_sbox = inv_sbox_table(&sbox_table());

        // Chosen-input traces: N random ciphertext blocks, each
        // contributing one (ciphertext byte, Ty index) pair per
        // T-box position `q` (round 1 of decrypt: the T-box at
        // position `q` reads the raw ciphertext byte `ct[q]` and
        // its output is the Ty-table index).
        let mut blocks = Vec::with_capacity(TRACES);
        for _ in 0..TRACES {
            blocks.push(rng.block());
        }
        // pairs[q] = [(ct[q], ty_index)] over all traces.
        let mut pairs: [Vec<(u8, u8)>; BLOCK_LEN] = Default::default();
        for ct in &blocks {
            for q in 0..BLOCK_LEN {
                let ty_index = tables.dec_tboxes[q * 256 + usize::from(ct[q])];
                pairs[q].push((ct[q], ty_index));
            }
        }

        let start = std::time::Instant::now();
        let mut recovered = [0_u8; BLOCK_LEN];
        for q in 0..BLOCK_LEN {
            let mut candidates = Vec::new();
            for guess in 0u8..=u8::MAX {
                let predicted: Vec<(u8, u8)> = pairs[q]
                    .iter()
                    .map(|&(ct, t)| (inv_sbox[usize::from(ct ^ guess)], t))
                    .collect();
                if solve_lin_map(&predicted).is_some() {
                    candidates.push(guess);
                }
            }
            assert_eq!(
                candidates.len(),
                1,
                "position {q}: expected exactly one key guess consistent with the traces, got {candidates:?}"
            );
            recovered[q] = candidates[0];
        }
        let elapsed = start.elapsed();
        assert_eq!(recovered, expected_rk14);
        eprintln!(
            "a3 red-team DCA: recovered decrypt round key 14 ({BLOCK_LEN} bytes) from {TRACES} exact traces in {elapsed:?} (host); full wrapping key NOT recovered from round 1 alone"
        );
    }

    /// Round 11 Fase A, tarea 3 (red-team A3): tamper + oracle at
    /// the crypto layer. One corrupted T-box entry and one corrupted
    /// Ty entry in a cloned table set must each make the unwrap
    /// produce a wrong key, and the AEAD open with that wrong key
    /// must fail closed with exactly the same error as a tampered
    /// wrapped key — no error path may distinguish "wrong table"
    /// from "wrong wrapped key". (The packer/native layers only
    /// propagate this error; the native `open_packed_dex_v2` maps
    /// every failure to the one generic string, verified by code
    /// reading in the TEST_LOG entry — the salt check precedes the
    /// unwrap there, so a wrong certificate fails fast before any
    /// table is built, which is a timing difference, not an error
    /// oracle: the certificate is public to anyone holding the
    /// APK, so it leaks nothing about the key.)
    #[test]
    fn a3_redteam_tamper_fails_closed_with_no_oracle() {
        use crate::open_aead;
        let key = key256("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let tables = WhiteBoxTables::generate(&key, b"a3-tamper");
        let content_key = [0x99_u8; 32];
        let mut wrapped = [0_u8; 32];
        tables.wrap_content_key_into(&content_key, &mut wrapped);
        let nonce = [0x11_u8; 24];
        let aad = b"a3-tamper-aad";
        let plaintext = b"dex unit bytes for tamper-oracle test";
        let sealed = crate::aead::seal_aead(&Zeroizing::new(content_key), &nonce, aad, plaintext)
            .expect("seal");
        // H2: the unwrap writes only into a caller-owned zeroizing
        // buffer; the closure takes that buffer, never a by-value
        // copy of the key.
        let open_with =
            |unwrapped: &Zeroizing<[u8; 32]>| open_aead(unwrapped, &nonce, aad, &sealed);
        let mut unwrapped = Zeroizing::new([0_u8; 32]);

        // Baseline: genuine tables open.
        tables.unwrap_content_key_into(&wrapped, &mut unwrapped);
        assert_eq!(open_with(&unwrapped).expect("genuine open"), plaintext);

        // One T-box entry, the one this wrapped key hits in decrypt
        // round 1, position 0 (input is the raw wrapped byte).
        let mut tampered_tbox = tables.clone();
        tampered_tbox.dec_tboxes[usize::from(wrapped[0])] ^= 0xff;
        tampered_tbox.unwrap_content_key_into(&wrapped, &mut unwrapped);
        assert_ne!(
            *unwrapped, content_key,
            "tampered T-box must change the unwrap"
        );
        let err_tbox = open_with(&unwrapped).expect_err("tampered T-box must fail closed");

        // One Ty entry, the one this wrapped key hits in decrypt
        // round 1, slot 0 (index is the genuine T-box output).
        let d_out = tables.dec_tboxes[usize::from(wrapped[0])];
        let mut tampered_ty = tables.clone();
        tampered_ty.dec_ty[usize::from(d_out)] ^= 0xffff_ffff;
        tampered_ty.unwrap_content_key_into(&wrapped, &mut unwrapped);
        assert_ne!(
            *unwrapped, content_key,
            "tampered Ty must change the unwrap"
        );
        let err_ty = open_with(&unwrapped).expect_err("tampered Ty must fail closed");

        // One byte in the wrapped key itself.
        let mut wrapped_bad = wrapped;
        wrapped_bad[0] ^= 0xff;
        tables.unwrap_content_key_into(&wrapped_bad, &mut unwrapped);
        let err_wrapped = open_with(&unwrapped).expect_err("bad wrapped must fail");

        // No oracle: all three failures are the identical error.
        assert_eq!(format!("{err_tbox:?}"), format!("{err_ty:?}"));
        assert_eq!(format!("{err_tbox:?}"), format!("{err_wrapped:?}"));
        assert!(
            !format!("{err_tbox:?}").contains("99"),
            "error must not name key bytes"
        );
    }

    /// Solve for an invertible GF(2)-linear map `D` with
    /// `lin_apply(D, v) == t` for every `(v, t)` pair, if one
    /// exists. Each output bit is an independent 8-unknown linear
    /// system over GF(2), solved by Gauss-Jordan elimination;
    /// free variables are set to 0 and the candidate is verified
    /// against all pairs, so a returned map is always a genuine
    /// fit and `None` means no linear map fits.
    fn solve_lin_map(pairs: &[(u8, u8)]) -> Option<LinMap> {
        let mut rows = [0_u8; 8];
        for (bit, row_slot) in rows.iter_mut().enumerate() {
            let mut mat: Vec<(u8, u8)> = pairs.iter().map(|&(v, t)| (v, (t >> bit) & 1)).collect();
            let mut where_col = [usize::MAX; 8];
            let mut pivot = 0_usize;
            for (col, where_slot) in where_col.iter_mut().enumerate() {
                let mut sel = None;
                for (r, row) in mat.iter().enumerate().skip(pivot) {
                    if (row.0 >> col) & 1 == 1 {
                        sel = Some(r);
                        break;
                    }
                }
                let Some(sel) = sel else { continue };
                mat.swap(pivot, sel);
                *where_slot = pivot;
                for r in 0..mat.len() {
                    if r != pivot && (mat[r].0 >> col) & 1 == 1 {
                        mat[r].0 ^= mat[pivot].0;
                        mat[r].1 ^= mat[pivot].1;
                    }
                }
                pivot += 1;
            }
            for (coeffs, rhs) in &mat {
                if *coeffs == 0 && *rhs == 1 {
                    return None;
                }
            }
            let mut row = 0_u8;
            for col in 0..8 {
                if where_col[col] != usize::MAX && mat[where_col[col]].1 == 1 {
                    row |= 1_u8 << col;
                }
            }
            *row_slot = row;
        }
        let map = LinMap { rows };
        if pairs.iter().all(|&(v, t)| lin_apply(map, v) == t) {
            Some(map)
        } else {
            None
        }
    }

    #[test]
    fn wipe_zeroizes_every_table_byte() {
        // Grupo 3 (M3): after wipe, the tables digest equals
        // the digest of a second wiped set (all zero bytes at
        // the same lengths) and differs from the live digest;
        // encryption through wiped tables no longer
        // reproduces the live output.
        let mut tables = WhiteBoxTables::generate(&[0x42_u8; 32], b"m3-wipe");
        let live_digest = tables.tables_digest();
        let block = [0x11_u8; BLOCK_LEN];
        let live_block = tables.encrypt_block(&block);
        tables.wipe();
        assert_ne!(tables.tables_digest(), live_digest);
        assert_ne!(tables.encrypt_block(&block), live_block);
        let mut other = WhiteBoxTables::generate(&[0x99_u8; 32], b"other");
        other.wipe();
        assert_eq!(
            tables.tables_digest(),
            other.tables_digest(),
            "both wiped sets are the same zero bytes"
        );
    }
}
