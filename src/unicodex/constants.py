# SPDX-License-Identifier: MIT OR Apache-2.0
"""
constants.py —— Unicodex SDK 的量化常量（Quantified constants）。

本模块按 SDK-API.md §6 暴露所有跨语言统一的常量。数值全部来自
UCX-FORMAT.md（已源码核验），SDK 间数值必须一致，仅命名大小写本地化。

所有常量使用 Python 惯用的 SCREAMING_SNAKE 命名（见 SDK-API.md §2）。

These constants are the single numeric source of truth for the Python reader
SDK. Every value is traceable to a line in UCX-FORMAT.md so behaviour can be
verified against the reference Rust implementation.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# 容器级常量（Container-level）
# ---------------------------------------------------------------------------

# mimetype 字符串：必须是 ZIP 第一个条目、STORED、值如下（28 字节、无尾随换行）。
# UCX-FORMAT.md §2.1 / Appendix A。
MIMETYPE: str = "application/vnd.unicodex+zip"

# ZIP 本地文件头魔数，必须出现在文件 offset 0；否则拒绝（非 .ucx）。
ZIP_MAGIC: bytes = bytes([0x50, 0x4B, 0x03, 0x04])

# UCXE 加密容器魔数（"UCXE"），出现在归档内某个被加密条目的前 4 字节。
UCXE_MAGIC: bytes = bytes([0x55, 0x43, 0x58, 0x45])

# UCXE 格式版本，解析器拒绝其它版本。
UCXE_FORMAT_VERSION: int = 0x01

# 解析器接受的最高 UCX MAJOR 版本；MAJOR > 1 直接拒绝。
SUPPORTED_UCX_MAJOR: int = 1


# ---------------------------------------------------------------------------
# 对称算法 ID（UCXE 头部第 6 字节，0 基偏移 5）
# ---------------------------------------------------------------------------

ALGO_AES_256_GCM: int = 0x01        # nonce 12, tag 16
ALGO_AES_256_CBC: int = 0x02        # iv 16, mac 32 (HMAC-SHA256, Encrypt-then-MAC)
ALGO_CHACHA20_POLY1305: int = 0x03  # nonce 12, tag 16


# ---------------------------------------------------------------------------
# KDF ID（UCXE 头部第 7 字节，0 基偏移 6）
# ---------------------------------------------------------------------------

KDF_NONE: int = 0x00                # 直接密钥模式，无参数块
KDF_ARGON2ID: int = 0x01            # 参数块 12B: mem_kib:u32 ‖ time:u32 ‖ par:u32 (LE)
KDF_PBKDF2_HMAC_SHA256: int = 0x02  # 参数块 4B: iterations:u32 (LE)


# ---------------------------------------------------------------------------
# 长度（字节）
# ---------------------------------------------------------------------------

AEAD_NONCE_LEN: int = 12   # AES-GCM / ChaCha20-Poly1305 nonce
CBC_IV_LEN: int = 16       # AES-CBC IV
GCM_TAG_LEN: int = 16      # AES-GCM 认证标签
CHACHA_TAG_LEN: int = 16   # ChaCha20-Poly1305 认证标签
CBC_MAC_LEN: int = 32      # AES-CBC 的 HMAC-SHA256 标签
SALT_LEN: int = 16         # 解密路径要求 salt 恰好 16 字节


# ---------------------------------------------------------------------------
# KDF 默认参数与解析边界
# ---------------------------------------------------------------------------

ARGON2_VERSION: int = 0x13              # Argon2 v19
ARGON2_DEFAULT_MEM_KIB: int = 65536     # 64 MiB
ARGON2_DEFAULT_TIME: int = 3
ARGON2_DEFAULT_PARALLELISM: int = 4
# 解析时拒绝越界（UCX-FORMAT.md §8.1）。
ARGON2_MIN_MEM_KIB: int = 19456
ARGON2_MAX_MEM_KIB: int = 4194304
ARGON2_MIN_TIME: int = 2
ARGON2_MAX_TIME: int = 100
ARGON2_MIN_PARALLELISM: int = 1
# 参考 Argon2 C 库中 parallelism 为 uint8，上限 255。
ARGON2_MAX_PARALLELISM: int = 255

PBKDF2_DEFAULT_ITERS: int = 600000
# 解析时拒绝越界（UCX-FORMAT.md §8.2）。
PBKDF2_MIN_ITERS: int = 100000
PBKDF2_MAX_ITERS: int = 10000000


# ---------------------------------------------------------------------------
# 分块加密（大文件，明文 > 64 MiB）
# ---------------------------------------------------------------------------

CHUNK_THRESHOLD: int = 67108864  # 明文 > 64 MiB 才分块（严格 >）
CHUNK_SIZE: int = 1048576        # 1 MiB
# 子 nonce = base_nonce[0..8] ‖ u32_be(chunk_index)
# 分块 AEAD 解密时允许的最大块数（防止恶意 chunk_count 导致 DoS）。
MAX_CHUNK_COUNT: int = 16777216


# ---------------------------------------------------------------------------
# 签名（Ed25519 双层）
# ---------------------------------------------------------------------------

SIG_ALGO_ED25519_BLAKE3: int = 0x0001
ED25519_SIG_LEN: int = 64
ED25519_PUBKEY_LEN: int = 32
ED25519_SPKI_OID: str = "1.3.101.112"

# Layer 2 签名块常量。
L2_BLOCK_MAGIC: bytes = b"UCX Sig Block 1\0"  # 16 字节，含尾随 NUL
L2_PAIR_ID: int = 0x55435801
L2_CHUNK_PREFIX: int = 0xA5  # 分块摘要前缀字节
L2_TOP_PREFIX: int = 0x5A    # 顶层摘要前缀字节


# ---------------------------------------------------------------------------
# 解析器边界（拒绝而非崩溃；UCX-FORMAT.md §7.2）
# ---------------------------------------------------------------------------

MAX_SALT_LEN: int = 1024
MAX_IV_LEN: int = 256
MAX_CIPHERTEXT_LEN: int = 16 * 1024 * 1024 * 1024  # 16 GiB
