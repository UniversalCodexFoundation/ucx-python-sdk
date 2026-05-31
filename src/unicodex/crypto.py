# SPDX-License-Identifier: MIT OR Apache-2.0
"""
crypto.py —— UCXE 加密容器解析与解密（Decryption）。

实现 UCX-FORMAT.md §7、§8：
- UCXE 二进制头部解析（field-by-field，整数 LE）。
- 直接密钥（KDF=None）与口令（Argon2id / PBKDF2）两种模式。
- AES-256-GCM、ChaCha20-Poly1305（AEAD），AES-256-CBC + HMAC-SHA256（EtM）。
- 分块模式（明文 > 64 MiB）：每块独立 nonce 与 tag。

关键正确性点（极易错，务必照规范）：
- UCXE 头部字段序：magic(4)|ver(1)|algo(1)|kdf(1)|flags(1)|KDF参数(0/4/12)|
  saltLen(u16)|salt|ivLen(u16)|iv|ctLen(u64)|ciphertext|tag。整数 LE。
- AEAD 的 AAD = header(8) ‖ kdf_params ‖ salt（用磁盘上的原始 flags 字节，
  含 reserved bits）。
- AES-CBC 的 HMAC 覆盖 header(8) ‖ iv ‖ ciphertext（仅 8 字节头，不含 kdf/salt）。
- 口令先做 Unicode NFC 归一化再进 KDF。
- 解密失败统一折叠为不透明 DecryptionError（防 oracle）。
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import unicodedata
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from . import constants as C
from .errors import DecryptionError

# argon2-cffi 低层 API：hash_secret_raw 直接产出原始派生字节。
try:
    from argon2.low_level import Type as _Argon2Type
    from argon2.low_level import hash_secret_raw as _argon2_raw

    _ARGON2_AVAILABLE = True
except Exception:  # pragma: no cover - 缺库降级
    _ARGON2_AVAILABLE = False


def is_ucxe(data: bytes) -> bool:
    """前 4 字节是否等于 UCXE magic。"""
    return len(data) >= 4 and data[:4] == C.UCXE_MAGIC


@dataclass
class _UcxeHeader:
    """解析后的 UCXE 头部与各段（内部使用，不公开）。"""

    header8: bytes      # magic(4)|ver(1)|algo(1)|kdf(1)|raw_flags(1)
    algo: int
    kdf: int
    raw_flags: int
    chunked: bool
    kdf_params: bytes   # 原始 LE 字节（0/4/12）
    salt: bytes
    iv: bytes
    ciphertext: bytes
    tag: bytes


def _parse_ucxe(data: bytes) -> _UcxeHeader:
    """
    解析 UCXE 二进制为 :class:`_UcxeHeader`。

    任何结构性错误（magic/version 非法、长度越界、字段不足）抛
    :class:`DecryptionError`——折叠为不透明错误，避免成为格式 oracle。
    """
    try:
        if len(data) < 8:
            raise DecryptionError()
        if data[:4] != C.UCXE_MAGIC:
            raise DecryptionError()
        version = data[4]
        if version != C.UCXE_FORMAT_VERSION:
            raise DecryptionError()
        algo = data[5]
        kdf = data[6]
        raw_flags = data[7]
        if algo not in (C.ALGO_AES_256_GCM, C.ALGO_AES_256_CBC, C.ALGO_CHACHA20_POLY1305):
            raise DecryptionError()
        if kdf not in (C.KDF_NONE, C.KDF_ARGON2ID, C.KDF_PBKDF2_HMAC_SHA256):
            raise DecryptionError()

        header8 = data[:8]
        chunked = bool(raw_flags & 0x01)  # bit0 = chunked

        off = 8
        # KDF 参数块（field #6）：长度由 KDF id 决定。
        if kdf == C.KDF_NONE:
            kdf_params = b""
        elif kdf == C.KDF_ARGON2ID:
            kdf_params = data[off:off + 12]
            if len(kdf_params) != 12:
                raise DecryptionError()
            off += 12
        else:  # PBKDF2
            kdf_params = data[off:off + 4]
            if len(kdf_params) != 4:
                raise DecryptionError()
            off += 4

        # Salt（field #7/#8）。
        (salt_len,) = struct.unpack_from("<H", data, off)
        off += 2
        if salt_len > C.MAX_SALT_LEN:
            raise DecryptionError()
        salt = data[off:off + salt_len]
        if len(salt) != salt_len:
            raise DecryptionError()
        off += salt_len

        # IV/Nonce（field #9/#10）。
        (iv_len,) = struct.unpack_from("<H", data, off)
        off += 2
        if iv_len > C.MAX_IV_LEN:
            raise DecryptionError()
        iv = data[off:off + iv_len]
        if len(iv) != iv_len:
            raise DecryptionError()
        off += iv_len

        # Ciphertext（field #11/#12）。
        (ct_len,) = struct.unpack_from("<Q", data, off)
        off += 8
        if ct_len > C.MAX_CIPHERTEXT_LEN:
            raise DecryptionError()
        ciphertext = data[off:off + ct_len]
        if len(ciphertext) != ct_len:
            raise DecryptionError()
        off += ct_len

        # Auth Tag（field #13）：无长度前缀，长度由算法决定。
        if algo == C.ALGO_AES_256_CBC:
            tag_len = C.CBC_MAC_LEN
        else:
            tag_len = C.GCM_TAG_LEN  # GCM 与 ChaCha 均为 16
        tag = data[off:off + tag_len]
        if len(tag) != tag_len:
            raise DecryptionError()

        return _UcxeHeader(
            header8=header8,
            algo=algo,
            kdf=kdf,
            raw_flags=raw_flags,
            chunked=chunked,
            kdf_params=kdf_params,
            salt=salt,
            iv=iv,
            ciphertext=ciphertext,
            tag=tag,
        )
    except DecryptionError:
        raise
    except Exception as exc:  # noqa: BLE001 - 任何解析异常折叠为不透明错误
        raise DecryptionError() from exc


def _validate_kdf_params(kdf: int, params: bytes) -> tuple[int, ...]:
    """
    解析并校验 KDF 参数块，越界即抛 DecryptionError（UCX-FORMAT.md §8）。

    返回：Argon2id -> (mem_kib, time, parallelism)；PBKDF2 -> (iterations,)。
    """
    if kdf == C.KDF_ARGON2ID:
        mem_kib, time_cost, parallelism = struct.unpack("<III", params)
        if not (C.ARGON2_MIN_MEM_KIB <= mem_kib <= C.ARGON2_MAX_MEM_KIB):
            raise DecryptionError()
        if not (C.ARGON2_MIN_TIME <= time_cost <= C.ARGON2_MAX_TIME):
            raise DecryptionError()
        if parallelism < C.ARGON2_MIN_PARALLELISM:
            raise DecryptionError()
        # Argon2 参考 C 实现中 parallelism 为 uint8，上限 255。
        if parallelism > C.ARGON2_MAX_PARALLELISM:
            raise DecryptionError()
        return (mem_kib, time_cost, parallelism)
    if kdf == C.KDF_PBKDF2_HMAC_SHA256:
        (iterations,) = struct.unpack("<I", params)
        if not (C.PBKDF2_MIN_ITERS <= iterations <= C.PBKDF2_MAX_ITERS):
            raise DecryptionError()
        return (iterations,)
    raise DecryptionError()


def _derive_key(
    passphrase: str,
    hdr: _UcxeHeader,
    out_len: int,
) -> bytes:
    """
    口令模式密钥派生：NFC 归一化 → KDF。

    salt 必须恰好 16 字节（UCX-FORMAT.md §7.8）。``out_len`` 为 32（AEAD）或
    64（CBC，enc+mac）。
    """
    if hdr.kdf == C.KDF_NONE:
        # 口令模式不应出现 KDF=None。
        raise DecryptionError()
    if len(hdr.salt) != C.SALT_LEN:
        raise DecryptionError()

    # NFC 归一化后取 UTF-8 字节。
    pw = unicodedata.normalize("NFC", passphrase).encode("utf-8")
    if len(pw) == 0:
        # 空口令被拒绝（UCX-FORMAT.md §8.3）。
        raise DecryptionError()

    params = _validate_kdf_params(hdr.kdf, hdr.kdf_params)

    if hdr.kdf == C.KDF_ARGON2ID:
        if not _ARGON2_AVAILABLE:  # pragma: no cover - 缺库
            raise DecryptionError()
        mem_kib, time_cost, parallelism = params
        try:
            return _argon2_raw(
                secret=pw,
                salt=hdr.salt,
                time_cost=time_cost,
                memory_cost=mem_kib,
                parallelism=parallelism,
                hash_len=out_len,
                type=_Argon2Type.ID,        # Argon2id
                version=C.ARGON2_VERSION,   # 0x13 (v19)
            )
        except Exception as exc:  # noqa: BLE001
            raise DecryptionError() from exc

    # PBKDF2-HMAC-SHA256
    (iterations,) = params
    try:
        return hashlib.pbkdf2_hmac("sha256", pw, hdr.salt, iterations, dklen=out_len)
    except Exception as exc:  # noqa: BLE001
        raise DecryptionError() from exc


def _build_aead_aad(hdr: _UcxeHeader) -> bytes:
    """
    构造 AEAD 模式的 AAD = header(8) ‖ kdf_params ‖ salt。

    使用磁盘上的原始 8 字节头部（含原始 flags、reserved bits）。
    UCX-FORMAT.md §7.6。
    """
    return hdr.header8 + hdr.kdf_params + hdr.salt


def _aead_decrypt(algo: int, key: bytes, nonce: bytes, ct_and_tag: bytes, aad: bytes) -> bytes:
    """用指定 AEAD 算法解密 ``ciphertext ‖ tag``。失败折叠为 DecryptionError。"""
    try:
        if algo == C.ALGO_AES_256_GCM:
            return AESGCM(key).decrypt(nonce, ct_and_tag, aad)
        if algo == C.ALGO_CHACHA20_POLY1305:
            return ChaCha20Poly1305(key).decrypt(nonce, ct_and_tag, aad)
        raise DecryptionError()
    except DecryptionError:
        raise
    except Exception as exc:  # noqa: BLE001 - 认证失败等一律折叠
        raise DecryptionError() from exc


def _decrypt_aead_nonchunked(hdr: _UcxeHeader, key: bytes) -> bytes:
    """非分块 AEAD 解密：要求 12 字节 nonce + 16 字节 tag。"""
    if len(hdr.iv) != C.AEAD_NONCE_LEN:
        raise DecryptionError()
    if len(hdr.tag) != C.GCM_TAG_LEN:
        raise DecryptionError()
    aad = _build_aead_aad(hdr)
    return _aead_decrypt(hdr.algo, key, hdr.iv, hdr.ciphertext + hdr.tag, aad)


def _decrypt_aead_chunked(hdr: _UcxeHeader, key: bytes) -> bytes:
    """
    分块 AEAD 解密（UCX-FORMAT.md §7.7）。

    field #10 的 IV 是 12 字节 base nonce；field #12 是序列化的 chunk stream：
        [ chunk_count : u32 LE ]
        repeat: [ ct_size : u32 LE ][ ciphertext ][ tag : 16 ]
    每块 nonce = base[0..8] ‖ u32_be(chunk_index)。

    chunk_aad = file_aad ‖ u32_le(chunk_count)：将总块数绑定到 AAD，
    防止攻击者通过截断尾部分块并篡改 chunk_count 来产生被截断的明文
    而不被检测（anti-truncation，对齐 Rust ucx-crypto/src/chunked.rs:135-140）。
    """
    if len(hdr.iv) != C.AEAD_NONCE_LEN:
        raise DecryptionError()
    file_aad = _build_aead_aad(hdr)
    stream = hdr.ciphertext
    try:
        (chunk_count,) = struct.unpack_from("<I", stream, 0)
        # 分块数量上限校验：防止恶意构造的 chunk_count 导致拒绝服务。
        if chunk_count > C.MAX_CHUNK_COUNT:
            raise DecryptionError()
        # 额外校验：chunk_count 不应超过剩余数据能容纳的块数
        # （每块至少 4 字节 ct_size + 16 字节 tag = 20 字节）。
        remaining = len(stream) - 4
        if remaining > 0 and chunk_count > remaining // 20:
            raise DecryptionError()
        off = 4
        base = hdr.iv
        # 构造 chunk_aad = file_aad ‖ u32_le(chunk_count)。
        # 将总块数绑定到每个分块的 AEAD 认证数据中，防止截断攻击。
        chunk_aad = file_aad + struct.pack("<I", chunk_count)
        out = bytearray()
        for idx in range(chunk_count):
            (ct_size,) = struct.unpack_from("<I", stream, off)
            off += 4
            ct = stream[off:off + ct_size]
            if len(ct) != ct_size:
                raise DecryptionError()
            off += ct_size
            tag = stream[off:off + C.GCM_TAG_LEN]
            if len(tag) != C.GCM_TAG_LEN:
                raise DecryptionError()
            off += C.GCM_TAG_LEN
            # 子 nonce = base[0..8] ‖ u32_be(idx)
            nonce = base[:8] + struct.pack(">I", idx)
            # 使用 chunk_aad（含 chunk_count）而非仅 file_aad。
            out += _aead_decrypt(hdr.algo, key, nonce, ct + tag, chunk_aad)
        return bytes(out)
    except DecryptionError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise DecryptionError() from exc


def _pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """
    PKCS#7 去填充（常量时间校验，失败抛 DecryptionError）。

    使用常量时间校验：即使 HMAC-EtM 在此之前以常量时间验证了完整性，
    此处仍避免基于填充值的分支，作为纵深防御（defense-in-depth）。
    """
    if len(data) == 0 or len(data) % block_size != 0:
        raise DecryptionError()
    pad = data[-1]
    # 常量时间检查 pad 合法性：1 <= pad <= block_size。
    # good 为 0 表示有效（累积 XOR/OR 差异），非 0 表示无效。
    good = 0
    # 如果 pad == 0 或 pad > block_size 则标记为失败。
    # 使用位运算：pad - 1 在 pad == 0 时下溢为 0xFF（unsigned 8-bit 语义），
    # 但 Python int 不会下溢，所以显式判断。
    if pad < 1 or pad > block_size:
        # 仍遍历所有填充字节以保持常量时间。
        for i in range(block_size):
            _ = data[len(data) - 1 - i]
        raise DecryptionError()
    # 常量时间校验所有填充字节一致。
    for i in range(block_size):
        # 仅当 i < pad 时需要校验 data[-1-i] == pad。
        b = data[len(data) - 1 - i]
        # in_pad = 1 if i < pad else 0（用位运算模拟）。
        in_pad = 1 if i < pad else 0
        # 如果在填充范围内且字节不等于 pad，则累积差异。
        good |= in_pad * (b ^ pad)
    if good != 0:
        raise DecryptionError()
    return data[:-pad]


def _decrypt_cbc(hdr: _UcxeHeader, key: bytes) -> bytes:
    """
    AES-256-CBC + HMAC-SHA256（Encrypt-then-MAC）解密。

    key 为 64 字节：enc_key=key[0:32]，mac_key=key[32:64]。
    先用 mac_key 校验 HMAC 覆盖 header(8) ‖ iv ‖ ciphertext（常量时间），
    通过后 AES-CBC 解密 + PKCS#7 去填充（UCX-FORMAT.md §7.9）。
    """
    if len(key) != 64:
        raise DecryptionError()
    if len(hdr.iv) != C.CBC_IV_LEN:
        raise DecryptionError()
    if len(hdr.tag) != C.CBC_MAC_LEN:
        raise DecryptionError()
    enc_key = key[:32]
    mac_key = key[32:64]

    # HMAC AAD = 8 字节头部（不含 kdf_params / salt）。
    mac_input = hdr.header8 + hdr.iv + hdr.ciphertext
    computed = hmac.new(mac_key, mac_input, hashlib.sha256).digest()
    if not hmac.compare_digest(computed, hdr.tag):
        raise DecryptionError()

    try:
        cipher = Cipher(algorithms.AES(enc_key), modes.CBC(hdr.iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(hdr.ciphertext) + decryptor.finalize()
    except Exception as exc:  # noqa: BLE001
        raise DecryptionError() from exc
    return _pkcs7_unpad(padded, 16)


def _zero_bytearray(ba: bytearray) -> None:
    """
    尽力清零 bytearray 中的密钥材料（best-effort key zeroization）。

    在 CPython 中 bytearray 的底层 buffer 可被直接覆写，
    因此循环清零是有效的。对不可变 bytes 对象无法清零，
    故密钥应尽量使用 bytearray 持有。
    """
    for i in range(len(ba)):
        ba[i] = 0


def decrypt_with_key(ucxe: bytes, key: bytes) -> bytes:
    """
    直接密钥模式解密（KDF=None）。``key`` 为 32 字节。

    AES-CBC 在直接密钥模式被拒（需要 64 字节）。任何失败折叠为
    :class:`DecryptionError`。
    """
    hdr = _parse_ucxe(ucxe)
    # 直接密钥模式要求 KDF=None（密钥已就绪）。
    if hdr.kdf != C.KDF_NONE:
        raise DecryptionError()
    if len(key) != 32:
        raise DecryptionError()

    if hdr.algo == C.ALGO_AES_256_CBC:
        # 直接密钥模式拒绝 CBC（需 enc+mac 共 64 字节）。
        raise DecryptionError()
    # 注意：直接密钥模式下 key 由调用方拥有，不在此清零。
    if hdr.chunked:
        return _decrypt_aead_chunked(hdr, key)
    return _decrypt_aead_nonchunked(hdr, key)


def decrypt_with_passphrase(ucxe: bytes, passphrase: str) -> bytes:
    """
    口令模式解密（KDF≠None）。

    流程：NFC 归一化口令 → KDF 派生密钥（AEAD 32 字节 / CBC 64 字节）→
    解密。任何失败折叠为 :class:`DecryptionError`。
    解密完成后（无论成功与否）清零派生密钥材料（best-effort）。
    """
    hdr = _parse_ucxe(ucxe)
    if hdr.kdf == C.KDF_NONE:
        # 口令模式要求有 KDF。
        raise DecryptionError()

    out_len = 64 if hdr.algo == C.ALGO_AES_256_CBC else 32
    # 派生密钥存入 bytearray 以便后续清零。
    derived = bytearray(_derive_key(passphrase, hdr, out_len))

    try:
        if hdr.algo == C.ALGO_AES_256_CBC:
            # CBC 永不分块。
            return _decrypt_cbc(hdr, bytes(derived))

        if hdr.chunked:
            return _decrypt_aead_chunked(hdr, bytes(derived))
        return _decrypt_aead_nonchunked(hdr, bytes(derived))
    finally:
        # 无论解密成功与否，清零派生密钥材料（best-effort）。
        _zero_bytearray(derived)
