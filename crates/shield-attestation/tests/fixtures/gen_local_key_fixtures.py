#!/usr/bin/env python3
"""Generate test fixtures for the D3 local key attestation verifier.

Chains are synthetic (test roots, NOT Google's) and live only under
crates/shield-attestation/tests/fixtures/local_key/. The verifier pins
Google's roots; these fixtures are verified against pins injected by
the tests, which is exactly what proves the pin — not the signature
shape — is what decides acceptance (an emulator/test root chain is
rejected against the Google pins, accepted against its own pin).

KeyDescription (OID 1.3.6.1.4.1.11129.2.1.17) is built by hand here:
Android Keystore emits it as
  SEQUENCE { INTEGER version, ENUMERATED attestationSecurityLevel,
             INTEGER keymasterVersion, ENUMERATED keymasterSecurityLevel,
             OCTET STRING challenge, OCTET STRING uniqueId,
             SEQUENCE softwareEnforced, SEQUENCE teeEnforced }
with purpose [1] EXPLICIT SET OF INTEGER inside the enforced list.

Outputs (DER, leaf first, root last — KeyStore.getCertificateChain order):
  chain-ec.der          EC P-256 root -> EC intermediate -> EC leaf (TEE/TEE, challenge A)
  chain-rsa.der         RSA-2048 root -> EC intermediate -> EC leaf (TEE/TEE, challenge A)
  chain-p384.der        EC P-384 root -> EC P-384 intermediate -> EC leaf (StrongBox/TEE, challenge A)
  chain-software.der    EC root -> EC leaf, levels Software/Software (challenge A)
  chain-wrong-challenge.der  EC root -> EC leaf, TEE/TEE, challenge B
  chain-other-root.der  EC root #2 -> EC leaf (TEE/TEE, challenge A) — the "emulator" root
  leaf-ec-tampered.der  leaf of chain-ec with its last signature byte flipped
  google-root-rsa.der / google-root-p384.der  the published Google roots (pin fixtures)
Requires: openssl CLI, python3.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "local_key")
os.makedirs(OUT, exist_ok=True)
WORK = os.path.join(OUT, ".gen")
os.makedirs(WORK, exist_ok=True)

CHALLENGE_A = b"nexora-test-challenge-1"
CHALLENGE_B = b"nexora-test-challenge-2"


def run(*args, **kwargs):
    subprocess.run(args, check=True, cwd=WORK, **kwargs)


# --- minimal DER encoder -------------------------------------------------
def der_len(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag, content):
    return bytes([tag]) + der_len(len(content)) + content


def der_int(n):
    if n == 0:
        return tlv(0x02, b"\x00")
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return tlv(0x02, body)


def der_enum(n):
    return tlv(0x0A, bytes([n]))


def der_octet(data):
    return tlv(0x04, data)


def der_seq(*parts):
    return tlv(0x30, b"".join(parts))


def der_set(*parts):
    return tlv(0x31, b"".join(parts))


def key_description(challenge, attest_level, km_level, purpose_in_tee=True,
                    version=4, km_version=4):
    """KeyDescription DER. purpose Sign(2) in teeEnforced (or softwareEnforced)."""
    purpose = tlv(0xA1, der_set(der_int(2)))  # [1] EXPLICIT SET { Sign }
    if purpose_in_tee:
        software, tee = der_seq(), der_seq(purpose)
    else:
        software, tee = der_seq(purpose), der_seq()
    return der_seq(
        der_int(version),
        der_enum(attest_level),
        der_int(km_version),
        der_enum(km_level),
        der_octet(challenge),
        der_octet(b""),
        software,
        tee,
    )


def extfile_for(kd_der, path):
    with open(os.path.join(WORK, path), "w") as f:
        f.write("1.3.6.1.4.1.11129.2.1.17=DER:" + kd_der.hex() + "\n")


# --- openssl helpers ------------------------------------------------------
def ec_key(name, curve):
    run("openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", name)


def rsa_key(name, bits="2048"):
    run("openssl", "genrsa", "-out", name, bits)


def self_signed(key, cert, subj, days="3650", extra_args=()):
    run("openssl", "req", "-new", "-x509", "-key", key, "-out", cert,
        "-days", days, "-subj", subj, *extra_args)


def sign_csr(csr, ca_cert, ca_key, out, days="3650", extfile=None):
    args = ["openssl", "x509", "-req", "-in", csr, "-CA", ca_cert,
            "-CAkey", ca_key, "-CAcreateserial", "-out", out, "-days", days]
    if extfile:
        args += ["-extfile", extfile]
    run(*args)


def make_ca_cert(key, cert, subj):
    ext = "ca.ext"
    with open(os.path.join(WORK, ext), "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    run("openssl", "req", "-new", "-x509", "-key", key, "-out", cert,
        "-days", "3650", "-subj", subj, "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")


def make_leaf(ca_cert, ca_key, cn, kd_der, out_der, curve="prime256v1"):
    run("openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", "leaf-key.pem")
    run("openssl", "req", "-new", "-key", "leaf-key.pem", "-out", "leaf.csr",
        "-subj", f"/CN={cn}")
    extfile_for(kd_der, "leaf.ext")
    sign_csr("leaf.csr", ca_cert, ca_key, "leaf.pem", extfile="leaf.ext")
    run("openssl", "x509", "-in", "leaf.pem", "-outform", "DER", "-out", out_der)


def pem_to_der(pem, der):
    run("openssl", "x509", "-in", pem, "-outform", "DER", "-out", der)


def chain(out, *ders):
    with open(os.path.join(OUT, out), "wb") as f:
        for d in ders:
            f.write(open(os.path.join(WORK, d), "rb").read())


# --- chain A: EC P-256 root -> EC intermediate -> EC leaf (TEE/TEE) ------
ec_key("rootA-key.pem", "prime256v1")
make_ca_cert("rootA-key.pem", "rootA.pem", "/CN=Test Attestation Root EC")
pem_to_der("rootA.pem", "rootA.der")
ec_key("intA-key.pem", "prime256v1")
run("openssl", "req", "-new", "-key", "intA-key.pem", "-out", "intA.csr",
    "-subj", "/CN=Test Attestation Intermediate EC")
sign_csr("intA.csr", "rootA.pem", "rootA-key.pem", "intA.pem")
# intermediate must be a CA to sign the leaf: re-issue with CA extensions
ext_ca = "int-ca.ext"
with open(os.path.join(WORK, ext_ca), "w") as f:
    f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
run("openssl", "x509", "-req", "-in", "intA.csr", "-CA", "rootA.pem",
    "-CAkey", "rootA-key.pem", "-CAcreateserial", "-out", "intA.pem",
    "-days", "3650", "-extfile", ext_ca)
pem_to_der("intA.pem", "intA.der")
make_leaf("intA.pem", "intA-key.pem", "Test Attestation Leaf EC",
          key_description(CHALLENGE_A, 1, 1), "leafA.der")
chain("chain-ec.der", "leafA.der", "intA.der", "rootA.der")

# tampered leaf: flip the last byte (inside the signatureValue)
leaf = bytearray(open(os.path.join(WORK, "leafA.der"), "rb").read())
leaf[-1] ^= 0x01
open(os.path.join(OUT, "leaf-ec-tampered.der"), "wb").write(bytes(leaf))
# a chain carrying the tampered leaf (same intermediate + root)
with open(os.path.join(OUT, "chain-ec-tampered.der"), "wb") as f:
    f.write(bytes(leaf))
    f.write(open(os.path.join(WORK, "intA.der"), "rb").read())
    f.write(open(os.path.join(WORK, "rootA.der"), "rb").read())

# --- chain B: RSA-2048 root -> EC intermediate -> EC leaf ----------------
rsa_key("rootB-key.pem")
make_ca_cert("rootB-key.pem", "rootB.pem", "/CN=Test Attestation Root RSA")
pem_to_der("rootB.pem", "rootB.der")
ec_key("intB-key.pem", "prime256v1")
run("openssl", "req", "-new", "-key", "intB-key.pem", "-out", "intB.csr",
    "-subj", "/CN=Test Attestation Intermediate RSA-Root")
run("openssl", "x509", "-req", "-in", "intB.csr", "-CA", "rootB.pem",
    "-CAkey", "rootB-key.pem", "-CAcreateserial", "-out", "intB.pem",
    "-days", "3650", "-extfile", ext_ca)
pem_to_der("intB.pem", "intB.der")
make_leaf("intB.pem", "intB-key.pem", "Test Attestation Leaf RSA-Root",
          key_description(CHALLENGE_A, 1, 1), "leafB.der")
chain("chain-rsa.der", "leafB.der", "intB.der", "rootB.der")

# --- chain C: EC P-384 root -> EC P-384 intermediate -> EC leaf (StrongBox)
ec_key("rootC-key.pem", "secp384r1")
make_ca_cert("rootC-key.pem", "rootC.pem", "/CN=Test Attestation Root P384")
pem_to_der("rootC.pem", "rootC.der")
ec_key("intC-key.pem", "secp384r1")
run("openssl", "req", "-new", "-key", "intC-key.pem", "-out", "intC.csr",
    "-subj", "/CN=Test Attestation Intermediate P384")
run("openssl", "x509", "-req", "-in", "intC.csr", "-CA", "rootC.pem",
    "-CAkey", "rootC-key.pem", "-CAcreateserial", "-out", "intC.pem",
    "-days", "3650", "-extfile", ext_ca)
pem_to_der("intC.pem", "intC.der")
make_leaf("intC.pem", "intC-key.pem", "Test Attestation Leaf P384-Root",
          key_description(CHALLENGE_A, 2, 1), "leafC.der")
chain("chain-p384.der", "leafC.der", "intC.der", "rootC.der")

# --- chain D: software levels (rejected) ---------------------------------
make_leaf("intA.pem", "intA-key.pem", "Test Attestation Leaf Software",
          key_description(CHALLENGE_A, 0, 0, purpose_in_tee=False), "leafD.der")
chain("chain-software.der", "leafD.der", "intA.der", "rootA.der")

# --- chain E: wrong challenge (rejected) ---------------------------------
make_leaf("intA.pem", "intA-key.pem", "Test Attestation Leaf Wrong Challenge",
          key_description(CHALLENGE_B, 1, 1), "leafE.der")
chain("chain-wrong-challenge.der", "leafE.der", "intA.der", "rootA.der")

# --- chain H: second test root (the "emulator" root) ---------------------
ec_key("rootH-key.pem", "prime256v1")
make_ca_cert("rootH-key.pem", "rootH.pem", "/CN=Other Test Root")
pem_to_der("rootH.pem", "rootH.der")
make_leaf("rootH.pem", "rootH-key.pem", "Test Attestation Leaf Other Root",
          key_description(CHALLENGE_A, 1, 1), "leafH.der")
chain("chain-other-root.der", "leafH.der", "rootH.der")

# --- Google roots (pin fixtures, from the published endpoint) ------------
# Fetched from https://android.googleapis.com/attestation/root on
# 2026-12-10 and verified with openssl (legacy RSA root: serial
# f92009e853b6b0450, 2022-03-20 -> 2042-03-15; P-384 root:
# CN=Key Attestation CA1, 2025-07-17 -> 2035-07-15). Embedded here
# so fixture generation never depends on /tmp or the network.
GOOGLE_ROOT_RSA_PEM = """-----BEGIN CERTIFICATE-----
MIIFHDCCAwSgAwIBAgIJAPHBcqaZ6vUdMA0GCSqGSIb3DQEBCwUAMBsxGTAXBgNV
BAUTEGY5MjAwOWU4NTNiNmIwNDUwHhcNMjIwMzIwMTgwNzQ4WhcNNDIwMzE1MTgw
NzQ4WjAbMRkwFwYDVQQFExBmOTIwMDllODUzYjZiMDQ1MIICIjANBgkqhkiG9w0B
AQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdS
Sxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7
tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggj
nar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGq
C4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQ
oVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+O
JtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/Eg
sTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRi
igHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+M
RPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9E
aDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5Um
AGMCAwEAAaNjMGEwHQYDVR0OBBYEFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMB8GA1Ud
IwQYMBaAFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMA8GA1UdEwEB/wQFMAMBAf8wDgYD
VR0PAQH/BAQDAgIEMA0GCSqGSIb3DQEBCwUAA4ICAQB8cMqTllHc8U+qCrOlg3H7
174lmaCsbo/bJ0C17JEgMLb4kvrqsXZs01U3mB/qABg/1t5Pd5AORHARs1hhqGIC
W/nKMav574f9rZN4PC2ZlufGXb7sIdJpGiO9ctRhiLuYuly10JccUZGEHpHSYM2G
tkgYbZba6lsCPYAAP83cyDV+1aOkTf1RCp/lM0PKvmxYN10RYsK631jrleGdcdkx
oSK//mSQbgcWnmAEZrzHoF1/0gso1HZgIn0YLzVhLSA/iXCX4QT2h3J5z3znluKG
1nv8NQdxei2DIIhASWfu804CA96cQKTTlaae2fweqXjdN1/v2nqOhngNyz1361mF
mr4XmaKH/ItTwOe72NI9ZcwS1lVaCvsIkTDCEXdm9rCNPAY10iTunIHFXRh+7KPz
lHGewCq/8TOohBRn0/NNfh7uRslOSZ/xKbN9tMBtw37Z8d2vvnXq/YWdsm1+JLVw
n6yYD/yacNJBlwpddla8eaVMjsF6nBnIgQOf9zKSe06nSTqvgwUHosgOECZJZ1Eu
zbH4yswbt02tKtKEFhx+v+OTge/06V+jGsqTWLsfrOCNLuA8H++z+pUENmpqnnHo
vaI47gC+TNpkgYGkkBT6B/m/U01BuOBBTzhIlMEZq9qkDWuM2cA5kW5V3FJUcfHn
w1IdYIg2Wxg7yHcQZemFQg==
-----END CERTIFICATE-----
"""

GOOGLE_ROOT_P384_PEM = """-----BEGIN CERTIFICATE-----
MIICIjCCAaigAwIBAgIRAISp0Cl7DrWK5/8OgN52BgUwCgYIKoZIzj0EAwMwUjEc
MBoGA1UEAwwTS2V5IEF0dGVzdGF0aW9uIENBMTEQMA4GA1UECwwHQW5kcm9pZDET
MBEGA1UECgwKR29vZ2xlIExMQzELMAkGA1UEBhMCVVMwHhcNMjUwNzE3MjIzMjE4
WhcNMzUwNzE1MjIzMjE4WjBSMRwwGgYDVQQDDBNLZXkgQXR0ZXN0YXRpb24gQ0Ex
MRAwDgYDVQQLDAdBbmRyb2lkMRMwEQYDVQQKDApHb29nbGUgTExDMQswCQYDVQQG
EwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABCPaI3FO3z5bBQo8cuiEas4HjqCt
G/mLFfRT0MsIssPBEEU5Cfbt6sH5yOAxqEi5QagpU1yX4HwnGb7OtBYpDTB57uH5
Eczm34A5FNijV3s0/f0UPl7zbJcTx6xwqMIRq6NCMEAwDwYDVR0TAQH/BAUwAwEB
/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFIyuyz7RkOb3NaBqQ5lZuA0QepA
MAoGCCqGSM49BAMDA2gAMGUCMETfjPO/HwqReR2CS7p0ZWoD/LHs6hDi422opifH
EUaYLxwGlT9SLdjkVpz0UUOR5wIxAIoGyxGKRHVTpqpGRFiJtQEOOTp/+s1GcxeY
uR2zh/80lQyu9vAFCj6E4AXc+osmRg==
-----END CERTIFICATE-----
"""

for pem_text, dst in [(GOOGLE_ROOT_RSA_PEM, "google-root-rsa.der"),
                      (GOOGLE_ROOT_P384_PEM, "google-root-p384.der")]:
    src = os.path.join(WORK, "google-root.pem")
    open(src, "w").write(pem_text)
    run("openssl", "x509", "-in", src, "-outform", "DER",
        "-out", os.path.join(OUT, dst))

# keep the test roots' DERs too (pins for the tests are computed from them)
for name in ["rootA.der", "rootB.der", "rootC.der", "rootH.der"]:
    run("cp", name, os.path.join(OUT, "test-" + name))

# --- RSA direct fixture: sign a message with the RSA test root --------
open(os.path.join(WORK, "rsa-msg.bin"), "wb").write(b"nexora-rsa-test-message")
run("openssl", "dgst", "-sha256", "-sign", "rootB-key.pem",
    "-out", "rsa-sig-sha256.bin", "rsa-msg.bin")
run("cp", "rsa-msg.bin", os.path.join(OUT, "rsa-msg.bin"))
run("cp", "rsa-sig-sha256.bin", os.path.join(OUT, "rsa-sig-sha256.bin"))

print("fixtures written to", OUT)
for f in sorted(os.listdir(OUT)):
    print(" ", f, os.path.getsize(os.path.join(OUT, f)))
