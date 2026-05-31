# SPDX-License-Identifier: MIT OR Apache-2.0
"""
test_conformance.py —— SDK-API.md §8 一致性测试 T1–T10。

所有断言来自 testdata/expected.json，对夹具 sample.ucx / sample-signed.ucx /
plain-*.ucxe 执行解析 / 验证 / 解密。

运行：pytest（在 sdk/python/ 目录）。
"""

from __future__ import annotations

import base64
import json
import os

import pytest

import unicodedata  # noqa: F401 - 间接保证 NFC 可用

import unicodex
from unicodex import SignatureStatus

# 夹具目录：优先使用同级 testdata/（自包含），其次回退到仓库根 sdk/testdata/。
_HERE = os.path.dirname(os.path.abspath(__file__))
_TESTDATA = os.path.normpath(os.path.join(_HERE, "..", "testdata"))


def _fixture(name: str) -> str:
    return os.path.join(_TESTDATA, name)


@pytest.fixture(scope="module")
def expected() -> dict:
    with open(_fixture("expected.json"), "r", encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# T1 —— open(sample.ucx).codex
# ---------------------------------------------------------------------------


def test_t1_codex(expected: dict) -> None:
    arc = unicodex.open(_fixture("sample.ucx"))
    codex = arc.codex
    exp = expected["archive"]
    assert codex.ucx_id == exp["ucx_id"]
    assert codex.title.main == exp["title"]
    assert codex.creators[0].name == exp["author"]
    assert codex.creators[0].role == "author"
    assert codex.language == exp["language"]


# ---------------------------------------------------------------------------
# T2 —— chapters()
# ---------------------------------------------------------------------------


def test_t2_chapters(expected: dict) -> None:
    arc = unicodex.open(_fixture("sample.ucx"))
    chapters = arc.chapters()
    exp_chapters = expected["archive"]["chapters"]
    assert len(chapters) == len(exp_chapters)
    ch = chapters[0]
    assert ch.title == exp_chapters[0]["title"]
    assert ch.file == exp_chapters[0]["file"]
    assert ch.path == "content/" + exp_chapters[0]["file"]


# ---------------------------------------------------------------------------
# T3 —— readChapterText("chapter-001.md")
# ---------------------------------------------------------------------------


def test_t3_read_chapter_text(expected: dict) -> None:
    arc = unicodex.open(_fixture("sample.ucx"))
    text = arc.read_chapter_text("chapter-001.md")
    exp = expected["archive"]["chapter_content"]["content/chapter-001.md"]
    assert text == exp


# ---------------------------------------------------------------------------
# T4 —— verifyIntegrity()(sample.ucx)
# ---------------------------------------------------------------------------


def test_t4_integrity(expected: dict) -> None:
    arc = unicodex.open(_fixture("sample.ucx"))
    result = arc.verify_integrity()
    assert result.valid is True
    exp_entries = {e["name"]: e for e in expected["archive"]["manifest_entries"]}
    assert len(result.entries) == len(exp_entries)
    for entry in result.entries:
        assert entry.valid is True
        # digest 用 Base64 比对（NOT hex）。
        assert entry.expected == exp_entries[entry.name]["blake3_base64"]
        assert entry.actual == exp_entries[entry.name]["blake3_base64"]


# ---------------------------------------------------------------------------
# T5 —— verifySignatures()(sample-signed.ucx)
# ---------------------------------------------------------------------------


def test_t5_verify_signed(expected: dict) -> None:
    arc = unicodex.open(_fixture("sample-signed.ucx"))
    result = arc.verify_signatures()
    sig = expected["signature"]
    assert result.status == SignatureStatus.VERIFIED
    assert result.layer1_valid is True
    assert result.layer2_valid is True
    assert result.layer1_present is True
    assert result.layer2_present is True
    signer = result.signers[0]
    assert signer.signer_id == sig["signer_id"]
    assert signer.subject_cn == sig["subject_cn"]
    # 注意：expected.json 使用键名 "fingerprint_sha256"，但实际值是 BLAKE3 指纹。
    # 键名是历史遗留的误导性命名（见审计报告建议重命名为 fingerprint_blake3）。
    assert signer.fingerprint == sig["fingerprint_sha256"]
    # certType 必须为 "self-signed"（来自 expected.json 的 cert_type 字段）。
    assert signer.cert_type == sig["cert_type"]
    assert signer.cert_type == "self-signed"


# ---------------------------------------------------------------------------
# T6 —— verifySignatures()(sample.ucx) -> UNSIGNED
# ---------------------------------------------------------------------------


def test_t6_verify_unsigned() -> None:
    arc = unicodex.open(_fixture("sample.ucx"))
    result = arc.verify_signatures()
    assert result.status == SignatureStatus.UNSIGNED
    assert result.layer1_present is False
    assert result.layer2_present is False


# ---------------------------------------------------------------------------
# T7 —— decryptWithKey(plain-aesgcm.ucxe, KEY)
# ---------------------------------------------------------------------------


def _direct_key(expected: dict) -> bytes:
    return base64.b64decode(expected["decryption"]["direct_key_base64"])


def test_t7_decrypt_aesgcm(expected: dict) -> None:
    key = _direct_key(expected)
    data = open(_fixture("plain-aesgcm.ucxe"), "rb").read()
    pt = unicodex.decrypt_with_key(data, key)
    assert pt == expected["decryption"]["plaintext"].encode("utf-8")


# ---------------------------------------------------------------------------
# T8 —— decryptWithKey(plain-chacha.ucxe, KEY)
# ---------------------------------------------------------------------------


def test_t8_decrypt_chacha(expected: dict) -> None:
    key = _direct_key(expected)
    data = open(_fixture("plain-chacha.ucxe"), "rb").read()
    pt = unicodex.decrypt_with_key(data, key)
    assert pt == expected["decryption"]["plaintext"].encode("utf-8")


# ---------------------------------------------------------------------------
# T9 —— decryptWithPassphrase(plain-pass.ucxe, "sdktest-passphrase")
# ---------------------------------------------------------------------------


def test_t9_decrypt_passphrase(expected: dict) -> None:
    case = next(c for c in expected["decryption"]["cases"] if c["mode"] == "passphrase")
    data = open(_fixture("plain-pass.ucxe"), "rb").read()
    pt = unicodex.decrypt_with_passphrase(data, case["passphrase"])
    assert pt == expected["decryption"]["plaintext"].encode("utf-8")


# ---------------------------------------------------------------------------
# T10 —— decryptWithKey(tampered ucxe, KEY) -> DecryptionError
# ---------------------------------------------------------------------------


def test_t10_tampered_raises(expected: dict) -> None:
    key = _direct_key(expected)
    data = bytearray(open(_fixture("plain-aesgcm.ucxe"), "rb").read())
    # 翻转密文区某字节（ciphertext 紧随 ctLen 之后；此处翻转倒数第 20 字节，
    # 落在 ciphertext 范围内）。
    data[-20] ^= 0xFF
    with pytest.raises(unicodex.DecryptionError):
        unicodex.decrypt_with_key(bytes(data), key)


def test_t10_tampered_header_raises(expected: dict) -> None:
    key = _direct_key(expected)
    data = bytearray(open(_fixture("plain-aesgcm.ucxe"), "rb").read())
    # 翻转 flags 字节（offset 7，reserved bit），AAD 含原始 flags ⇒ 认证失败。
    data[7] ^= 0x02
    with pytest.raises(unicodex.DecryptionError):
        unicodex.decrypt_with_key(bytes(data), key)


# ---------------------------------------------------------------------------
# 附加：capabilities / 常量 / is_ucxe 基本断言
# ---------------------------------------------------------------------------


def test_capabilities() -> None:
    caps = unicodex.capabilities()
    assert caps.parse is True
    assert caps.integrity is True
    assert caps.verify_signatures is True
    assert caps.decrypt_direct_key is True
    assert caps.decrypt_passphrase is True
    assert "AES-256-GCM" in caps.algorithms
    assert "ChaCha20-Poly1305" in caps.algorithms


def test_constants(expected: dict) -> None:
    assert unicodex.MIMETYPE == expected["mimetype"]["value"]
    assert unicodex.UCXE_MAGIC == b"UCXE"
    assert unicodex.L2_BLOCK_MAGIC == b"UCX Sig Block 1\0"


def test_is_ucxe() -> None:
    assert unicodex.is_ucxe(open(_fixture("plain-aesgcm.ucxe"), "rb").read()) is True
    arc = unicodex.open(_fixture("sample.ucx"))
    # 明文章节不是 UCXE。
    assert arc.is_chapter_encrypted("chapter-001.md") is False
