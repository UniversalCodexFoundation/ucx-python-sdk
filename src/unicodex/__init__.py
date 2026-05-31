# SPDX-License-Identifier: MIT OR Apache-2.0
"""
unicodex —— Unicodex (.ucx) 只读阅读器 SDK（Python）。

实现 SDK-API.md 的统一 API 契约：解析(parse) + 完整性校验(integrity) +
签名验证(verify) + 解密(decrypt)。不实现写入/签名/加密。

公开入口：
- :func:`open` / :func:`open_bytes` -> :class:`UcxArchive`
- 模块级解密函数：:func:`is_ucxe` / :func:`decrypt_with_key` /
  :func:`decrypt_with_passphrase`
- :func:`capabilities` -> :class:`Capabilities`
- 全部量化常量（``from unicodex import constants`` 或直接从包导出）。

能力分级：本 SDK 达 L3（解析 + 验签 + 解密），依赖 blake3、cryptography、
argon2-cffi。详见 :func:`capabilities` 与 README。
"""

from __future__ import annotations

# 公开操作。
from .archive import UcxArchive, open, open_bytes  # noqa: A004 - 契约要求 open 名

# 模块级解密 / UCXE 探测。
from .crypto import decrypt_with_key, decrypt_with_passphrase, is_ucxe

# 错误模型。
from .errors import (
    DecryptionError,
    InvalidFormat,
    IoError,
    NotFound,
    ParseError,
    Unsupported,
    UcxError,
)

# 数据模型。
from .models import (
    Capabilities,
    Chapter,
    Codex,
    Creator,
    Dates,
    Description,
    FileVersion,
    Identifier,
    IntegrityEntry,
    IntegrityResult,
    Manifest,
    ManifestEntry,
    Publisher,
    Rating,
    Rights,
    Series,
    Signer,
    SignatureResult,
    SignatureStatus,
    Structure,
    StructureNode,
    Title,
)

# 量化常量（同时以子模块形式暴露：unicodex.constants）。
from . import constants
from .constants import (
    AEAD_NONCE_LEN,
    ALGO_AES_256_CBC,
    ALGO_AES_256_GCM,
    ALGO_CHACHA20_POLY1305,
    ARGON2_DEFAULT_MEM_KIB,
    ARGON2_DEFAULT_PARALLELISM,
    ARGON2_DEFAULT_TIME,
    ARGON2_VERSION,
    CBC_IV_LEN,
    CBC_MAC_LEN,
    CHACHA_TAG_LEN,
    CHUNK_SIZE,
    CHUNK_THRESHOLD,
    ED25519_PUBKEY_LEN,
    ED25519_SIG_LEN,
    ED25519_SPKI_OID,
    GCM_TAG_LEN,
    KDF_ARGON2ID,
    KDF_NONE,
    KDF_PBKDF2_HMAC_SHA256,
    L2_BLOCK_MAGIC,
    L2_CHUNK_PREFIX,
    L2_PAIR_ID,
    L2_TOP_PREFIX,
    MIMETYPE,
    PBKDF2_DEFAULT_ITERS,
    SALT_LEN,
    SIG_ALGO_ED25519_BLAKE3,
    SUPPORTED_UCX_MAJOR,
    UCXE_FORMAT_VERSION,
    UCXE_MAGIC,
    ZIP_MAGIC,
)

__version__ = "0.4.0"

__all__ = [
    # 操作
    "open",
    "open_bytes",
    "UcxArchive",
    "is_ucxe",
    "decrypt_with_key",
    "decrypt_with_passphrase",
    "capabilities",
    # 错误
    "UcxError",
    "InvalidFormat",
    "NotFound",
    "ParseError",
    "Unsupported",
    "DecryptionError",
    "IoError",
    # 模型
    "Capabilities",
    "Chapter",
    "Codex",
    "Creator",
    "Dates",
    "Description",
    "FileVersion",
    "Identifier",
    "IntegrityEntry",
    "IntegrityResult",
    "Manifest",
    "ManifestEntry",
    "Publisher",
    "Rating",
    "Rights",
    "Series",
    "Signer",
    "SignatureResult",
    "SignatureStatus",
    "Structure",
    "StructureNode",
    "Title",
    # 常量子模块
    "constants",
    # 常量
    "MIMETYPE",
    "ZIP_MAGIC",
    "UCXE_MAGIC",
    "UCXE_FORMAT_VERSION",
    "SUPPORTED_UCX_MAJOR",
    "ALGO_AES_256_GCM",
    "ALGO_AES_256_CBC",
    "ALGO_CHACHA20_POLY1305",
    "KDF_NONE",
    "KDF_ARGON2ID",
    "KDF_PBKDF2_HMAC_SHA256",
    "AEAD_NONCE_LEN",
    "CBC_IV_LEN",
    "GCM_TAG_LEN",
    "CHACHA_TAG_LEN",
    "CBC_MAC_LEN",
    "SALT_LEN",
    "ARGON2_VERSION",
    "ARGON2_DEFAULT_MEM_KIB",
    "ARGON2_DEFAULT_TIME",
    "ARGON2_DEFAULT_PARALLELISM",
    "PBKDF2_DEFAULT_ITERS",
    "CHUNK_THRESHOLD",
    "CHUNK_SIZE",
    "SIG_ALGO_ED25519_BLAKE3",
    "ED25519_SIG_LEN",
    "ED25519_PUBKEY_LEN",
    "ED25519_SPKI_OID",
    "L2_BLOCK_MAGIC",
    "L2_PAIR_ID",
    "L2_CHUNK_PREFIX",
    "L2_TOP_PREFIX",
    "__version__",
]


def capabilities() -> Capabilities:
    """
    返回本 SDK 实际达到的能力（对齐 SDK-API.md §7）。

    本 Python SDK 达 L3：解析 + 验签 + 解密，依赖均已安装时各项为 True。
    若运行环境缺少 argon2-cffi，``decrypt_passphrase`` 仍报告其它 KDF 可用，
    但 argon2id 口令解密会抛不透明 DecryptionError——这里如实声明可用算法集。
    """
    # 探测 argon2 是否可用（影响 kdfs 列表）。
    try:
        import argon2.low_level  # noqa: F401

        argon2_ok = True
    except Exception:  # noqa: BLE001 pragma: no cover
        argon2_ok = False

    kdfs = ["pbkdf2"]
    if argon2_ok:
        kdfs.insert(0, "argon2id")

    return Capabilities(
        parse=True,
        integrity=True,
        verify_signatures=True,
        decrypt_direct_key=True,
        decrypt_passphrase=True,
        algorithms=["AES-256-GCM", "AES-256-CBC", "ChaCha20-Poly1305"],
        kdfs=kdfs,
    )
