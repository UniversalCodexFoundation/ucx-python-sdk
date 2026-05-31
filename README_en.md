<!-- SPDX-License-Identifier: MIT -->

English | [中文](README.md)

# unicodex (Python SDK)

A **read-only reader SDK** (Python implementation) for the Unicodex `.ucx` novel container.

Implements the four core capabilities defined in the [SDK-API.md](../SDK-API.md) unified API contract:

- **parse** -- Open an archive, parse `codex.json` / `struct.json` / `MANIFEST.MF`, list chapters, and read chapters.
- **integrity** -- BLAKE3 integrity verification (Base64 comparison for each manifest entry).
- **verify** -- Ed25519 **two-layer signature** verification (Layer 1 JAR-style SF/EC + Layer 2 APK-v2-style signature block).
- **decrypt** -- UCXE decryption: direct key (AES-GCM / ChaCha20-Poly1305) and passphrase mode (Argon2id / PBKDF2).

This SDK **does not implement writing / signing / encryption** -- it only provides reading and verification on the reader side.

Byte-level behavior is governed solely by [UCX-FORMAT.md](../UCX-FORMAT.md) as the authoritative specification.

---

## Installation

```bash
pip install unicodex
```

Or install from source (src layout) in editable mode:

```bash
cd sdk/python
pip install -e .
```

Runtime dependencies:

| Dependency | Purpose |
|------|------|
| [`blake3`](https://pypi.org/project/blake3/) | BLAKE3 integrity and signature digests |
| [`cryptography`](https://pypi.org/project/cryptography/) | AES-GCM / ChaCha20-Poly1305 / AES-CBC / Ed25519 / X.509 |
| [`argon2-cffi`](https://pypi.org/project/argon2-cffi/) | Argon2id passphrase KDF (low-level `hash_secret_raw`) |

PBKDF2, ZIP, and JSON use the standard library (`hashlib` / `zipfile` / `json`) with no third-party dependencies.

---

## Usage

### Opening and Parsing

```python
import unicodex

archive = unicodex.open("sample.ucx")          # or unicodex.open_bytes(data)

print(archive.codex.title.main)                # "Sample Novel"
print(archive.codex.ucx_id)                    # "urn:ucx:fe944340-..."
print(archive.codex.creators[0].name)          # "UCX Team"
print(archive.codex.language)                  # "en"

for ch in archive.chapters():                  # depth-first flattened leaves
    print(ch.title, ch.file, ch.path)          # "Chapter 1 chapter-001.md content/chapter-001.md"

print(archive.list_files())                    # all entry names in the archive
```

### Reading Chapters

```python
text = archive.read_chapter_text("chapter-001.md")     # str
raw  = archive.read_chapter("chapter-001.md")          # bytes (may be UCXE ciphertext)
enc  = archive.is_chapter_encrypted("chapter-001.md")  # bool
```

### Integrity Verification

```python
result = archive.verify_integrity()
print(result.valid)                            # True if and only if all entries pass
for e in result.entries:
    print(e.name, e.valid, e.expected, e.actual)   # digest is Base64 (not hex)
```

### Signature Verification

```python
archive = unicodex.open("sample-signed.ucx")
sig = archive.verify_signatures()

print(sig.status)            # "VERIFIED" / "UNSIGNED" / "VALID_WITH_WARNINGS" / "INVALID"
print(sig.layer1_valid, sig.layer2_valid)
signer = sig.signers[0]
print(signer.signer_id)      # "AUTHOR"
print(signer.subject_cn)     # "UCX Sample Signer"
print(signer.fingerprint)    # lowercase-hex BLAKE3(cert_der), 64 hex chars
print(signer.cert_type)      # "self-signed"
```

> Status determination strictly follows the UCX-FORMAT Section 6 status table: when both layers
> are present, any failure results in `INVALID`; when only one layer is present and valid,
> the result is `VALID_WITH_WARNINGS`; when neither layer is present, the result is `UNSIGNED`.

### Decryption (Module-Level Functions, Operating on UCXE Bytes)

```python
import base64, unicodex

ucxe = open("plain-aesgcm.ucxe", "rb").read()

# Direct key (KDF=None), key is 32 bytes
key = base64.b64decode("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
plaintext = unicodex.decrypt_with_key(ucxe, key)

# Passphrase mode (Argon2id / PBKDF2), automatic NFC normalization
plaintext = unicodex.decrypt_with_passphrase(
    open("plain-pass.ucxe", "rb").read(), "sdktest-passphrase"
)

# Detect whether data is UCXE
unicodex.is_ucxe(ucxe)   # True
```

Convenience methods (operating on archive chapters):

```python
pt = archive.read_chapter_decrypted_with_key("chapter-001.md", key)
pt = archive.read_chapter_decrypted_with_passphrase("chapter-001.md", "passphrase")
```

> **Decryption failures are folded into opaque errors**: any decryption failure (authentication
> tag mismatch, padding error, KDF out-of-bounds, header tampering, etc.) raises
> `unicodex.DecryptionError` with a fixed message that does not leak the root cause
> (oracle prevention, aligned with the reference implementation).

---

## Capability Matrix (`capabilities()`)

This SDK reaches **L3 (parse + signature verification + decryption)**.

```python
caps = unicodex.capabilities()
```

| Capability | Field | This SDK |
|------|------|--------|
| Parse / List / Read chapters | `parse` | True |
| BLAKE3 integrity | `integrity` | True |
| Ed25519 two-layer signature verification | `verify_signatures` | True |
| Direct key decryption | `decrypt_direct_key` | True |
| Passphrase decryption | `decrypt_passphrase` | True |
| Symmetric algorithms | `algorithms` | `AES-256-GCM`, `AES-256-CBC`, `ChaCha20-Poly1305` |
| KDF | `kdfs` | `argon2id`, `pbkdf2` |

Full format details supported:

- **Algorithms**: AES-256-GCM, ChaCha20-Poly1305 (AEAD), AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC).
- **KDF**: Argon2id (v19, default m=65536 KiB, t=3, p=4), PBKDF2-HMAC-SHA256 (default 600000).
- **Chunked mode**: AEAD chunking for plaintext > 64 MiB (each chunk has independent nonce/tag, sub-nonce = `base[0..8] || u32_be(idx)`). CBC is never chunked.
- **Signatures**: Ed25519 + BLAKE3 (algorithm id `0x0001`), both layers verified; certificate validity period and PEM/EC cross-validation.

---

## Quantified Constants

All SDK-API Section 6 constants are exposed using Python `SCREAMING_SNAKE` naming:

```python
unicodex.MIMETYPE                  # "application/vnd.unicodex+zip"
unicodex.UCXE_MAGIC                # b"UCXE"
unicodex.ALGO_AES_256_GCM          # 0x01
unicodex.KDF_ARGON2ID              # 0x01
unicodex.L2_BLOCK_MAGIC            # b"UCX Sig Block 1\0"
# ... see also the unicodex.constants submodule
```

---

## Conformance Tests

Implements T1--T10 from SDK-API Section 8, with assertions from `testdata/expected.json`:

```bash
cd sdk/python
pip install -e ".[test]"
pytest
```

`testdata/` is a self-contained copy (including `sample.ucx` / `sample-signed.ucx` / `plain-*.ucxe` /
`author.cert.pem` / `plain.txt`) and can be run independently.

| ID | Coverage |
|------|------|
| T1 | `open(sample.ucx).codex` fields |
| T2 | `chapters()` flattening |
| T3 | `read_chapter_text` |
| T4 | `verify_integrity` (Base64 digest comparison) |
| T5 | `verify_signatures`(signed) -> VERIFIED + signer metadata |
| T6 | `verify_signatures`(unsigned) -> UNSIGNED |
| T7/T8 | Direct key decryption AES-GCM / ChaCha20 |
| T9 | Passphrase decryption (Argon2id) |
| T10 | Tampered ciphertext/header -> `DecryptionError` |

---

## Limitations (Known Constraints)

- **Read-only**: Does not implement writing, signature generation, or encryption; this is by design for a reader SDK.
- **Signature block multi-signer**: The reference fixtures and reference implementation use a single-signer layout for the Layer 2 signature block. This SDK's Layer 2 parsing is implemented for a single-signer blob (consistent with the reference implementation). Layer 1 supports multiple signers (iterating over all `*.SF` files).
- **Certificate trust policy**: Consistent with the reference verifier, certificates are treated as self-signed; only the validity period window and embedded public key are checked. No CA chain / path validation is performed. Trust policy is left to the consuming application.
- **`SignatureStatus.VERIFIED`** corresponds to the contract enum value `VERIFIED` (i.e., `Valid` in the UCX-FORMAT status table).
- **Argon2id depends on `argon2-cffi`**: If this library is missing from the runtime environment, `capabilities().kdfs` will not include `argon2id`, and Argon2id passphrase decryption will raise `DecryptionError` (opaque). PBKDF2 is unaffected.
- **Large file chunked decryption**: Implemented and conformant with the specification, but not covered by fixtures (all fixtures use small files); the chunked path is verified through code review and format validation.

---

## Versioning

This SDK uses `X.Y.Z` versioning (see project ADR-012):
- **`X.Y`** (first two parts) = the supported **UCX standard version** (major.minor). **Same first two parts => same UCX standard support and identical public API**.
- **`Z`** (last part) = the SDK's own patch number (bug fixes only, no public API changes).

The current version **0.4.0** corresponds to UCX standard **0.4.x**. When the UCX standard upgrades to the next minor version (e.g., 0.5), a new SDK line (0.5.x) will be created, while the old standard line (0.4.x) **continues to receive patches and is not deprecated** (similar to how Python maintains multiple version series in parallel).

---

## License

MIT (consistent with the parent project), see [LICENSE](./LICENSE).
