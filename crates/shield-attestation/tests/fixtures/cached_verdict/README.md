# Cached-verdict fixtures (round 11 Fase D, tarea 4)

Test-only server key (P-256) and a verdict minted with it. The
private key was deleted after minting — only the public SPKI and
the signature remain, which is all a verifier test needs.

- `server-spki.der` — the test server public key, DER
  SubjectPublicKeyInfo (91 bytes). Its SHA-256 is the pin the
  test verifier trusts:
  `eebe0a8360165278893b8f1f8bc5033f329e9041360f2fb214db102b32048625`
- `verdict.bin` — the 54 canonical verdict bytes: magic `NXCV1`,
  challenge `[0x42; 32]`, `issued_at` 1799999940,
  `expires_at` 1800003600, strong flag `0x01`. The test `NOW` is
  1800000000, inside the window; the lifetime is 3600 s.
- `signature.bin` — the raw 64-byte ECDSA `r || s` (IEEE P1363)
  over the canonical bytes, ECDSA P-256 / SHA-256.

Regeneration (OpenSSL 3):

```sh
openssl ecparam -name prime256v1 -genkey -noout -out server-key.pem
openssl pkey -in server-key.pem -pubout -outform DER -out server-spki.der
# build verdict.bin: NXCV1 || challenge(32) || issued_at i64 BE ||
#   expires_at i64 BE || 0x01
openssl dgst -sha256 -sign server-key.pem -out signature.der verdict.bin
# convert the DER SEQUENCE { INTEGER r, INTEGER s } to raw r||s (64 bytes)
rm server-key.pem signature.der
```
