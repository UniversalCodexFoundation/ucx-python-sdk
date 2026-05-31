# SPDX-License-Identifier: MIT OR Apache-2.0
"""
signature.py —— Ed25519 双层签名验证（Signature verification）。

实现 UCX-FORMAT.md §6：
- Layer 1（JAR 风格 SF/EC，每签名者）：.EC 自定义二进制 blob，Ed25519 对 .SF
  原始字节验签；.SF 内 BLAKE3-Digest-Manifest = Base64(BLAKE3(整个 MANIFEST.MF))；
  证书 PEM 与 .EC 内嵌证书须一致。
- Layer 2（APK-v2 风格签名块）：在最后 local file 数据与 Central Directory 之间，
  magic "UCX Sig Block 1\0"；分块摘要 chunk 前缀 0xA5 / top 前缀 0x5A。

状态判定（UCX-FORMAT.md §6 状态表）：两层都在→任一失败即 INVALID；仅一层在且
有效→VALID_WITH_WARNINGS；都不在→UNSIGNED。
"""

from __future__ import annotations

import base64
import hmac as _hmac_mod
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

import blake3
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import constants as C
from .models import SignatureResult, SignatureStatus, Signer


# ---------------------------------------------------------------------------
# 证书工具
# ---------------------------------------------------------------------------


def _ed25519_pubkey_from_cert(cert: x509.Certificate) -> Ed25519PublicKey:
    """从 X.509 证书的 SubjectPublicKeyInfo 取 32 字节 Ed25519 公钥。"""
    pub = cert.public_key()
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("证书公钥不是 Ed25519")
    return pub


def _cert_der(cert: x509.Certificate) -> bytes:
    """返回证书的 DER 编码字节。"""
    return cert.public_bytes(serialization.Encoding.DER)


def _cert_fingerprint(cert_der: bytes) -> str:
    """证书指纹 = lowercase-hex BLAKE3(cert_der)，64 hex 字符。"""
    return blake3.blake3(cert_der).hexdigest()


def _cert_subject_cn(cert: x509.Certificate) -> str | None:
    """取证书 subject 的 CommonName（CN）。"""
    try:
        attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if attrs:
            return attrs[0].value
    except Exception:  # noqa: BLE001
        pass
    return None


def _cert_issuer_cn(cert: x509.Certificate) -> str | None:
    """取证书 issuer 的 CommonName（CN）。"""
    try:
        attrs = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if attrs:
            return attrs[0].value
    except Exception:  # noqa: BLE001
        pass
    return None


def _cert_type(cert: x509.Certificate) -> str:
    """subject-CN == issuer-CN ⇒ self-signed，否则 ca-issued。"""
    s = _cert_subject_cn(cert)
    i = _cert_issuer_cn(cert)
    return "self-signed" if (s is not None and s == i) else "ca-issued"


def _cert_time_valid(cert: x509.Certificate) -> bool:
    """校验证书有效期窗口（notBefore <= now <= notAfter）。"""
    now = datetime.now(timezone.utc)
    try:
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    except AttributeError:  # pragma: no cover - 旧版 cryptography
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    return not_before <= now <= not_after


# ---------------------------------------------------------------------------
# Layer 1：SF / EC
# ---------------------------------------------------------------------------


@dataclass
class _L1Signer:
    """Layer 1 单签名者的验证中间结果。"""

    signer_id: str
    cert_der: bytes | None = None
    subject_cn: str | None = None
    fingerprint: str | None = None
    cert_type: str | None = None
    valid: bool = False


def _parse_ec_blob(ec: bytes) -> tuple[bytes, bytes]:
    """
    解析 .EC 自定义二进制 blob，返回 (signature, cert_der)。

    布局：algoId u32LE | sigLen u32LE | sig | certLen u32LE | certDER。
    """
    off = 0
    (algo_id,) = struct.unpack_from("<I", ec, off)
    off += 4
    if algo_id != C.SIG_ALGO_ED25519_BLAKE3:
        raise ValueError("不支持的 .EC 签名算法 id")
    (sig_len,) = struct.unpack_from("<I", ec, off)
    off += 4
    sig = ec[off:off + sig_len]
    if len(sig) != sig_len:
        raise ValueError(".EC 签名长度不足")
    off += sig_len
    (cert_len,) = struct.unpack_from("<I", ec, off)
    off += 4
    cert_der = ec[off:off + cert_len]
    if len(cert_der) != cert_len:
        raise ValueError(".EC 证书长度不足")
    return sig, cert_der


def _sf_manifest_digest(sf_text: str) -> str | None:
    """从 .SF 文本中取 BLAKE3-Digest-Manifest 的值。"""
    for raw_line in sf_text.split("\n"):
        line = raw_line.rstrip("\r")
        prefix = "BLAKE3-Digest-Manifest: "
        if line.startswith(prefix):
            return line[len(prefix):]
    return None


def verify_layer1(
    signer_files: dict[str, dict[str, bytes]],
    manifest_bytes: bytes,
) -> tuple[bool, bool, list[_L1Signer]]:
    """
    验证 Layer 1。

    :param signer_files: {signer_id: {"sf": bytes, "ec": bytes, "pem": bytes|None}}。
    :param manifest_bytes: MANIFEST.MF 完整原始字节。
    :returns: (present, all_valid, signers)。
    """
    if not signer_files:
        return (False, False, [])

    # 整个 MANIFEST 的 Base64(BLAKE3)。
    manifest_digest = base64.standard_b64encode(
        blake3.blake3(manifest_bytes).digest()
    ).decode("ascii")

    results: list[_L1Signer] = []
    all_valid = True

    for signer_id, files in signer_files.items():
        res = _L1Signer(signer_id=signer_id)
        try:
            sf = files["sf"]
            ec = files["ec"]
            pem = files.get("pem")

            # 1) 比对 manifest digest。
            sf_text = sf.decode("utf-8")
            digest_in_sf = _sf_manifest_digest(sf_text)
            # 常量时间比较，防止计时侧信道泄漏 manifest 摘要。
            digest_matches = _hmac_mod.compare_digest(
                digest_in_sf or "", manifest_digest
            )

            # 2) 解析 .EC，验 Ed25519 over .SF 原始字节。
            sig, cert_der = _parse_ec_blob(ec)
            cert = x509.load_der_x509_certificate(cert_der)
            pub = _ed25519_pubkey_from_cert(cert)
            sig_valid = True
            try:
                pub.verify(sig, sf)
            except InvalidSignature:
                sig_valid = False

            # 3) 证书有效期。
            cert_time_valid = _cert_time_valid(cert)

            # 4) PEM 交叉校验（若存在）：PEM 的 DER 须与 .EC 内嵌 DER 一致。
            cert_pem_match = True
            if pem is not None:
                pem_cert = x509.load_pem_x509_certificate(pem)
                # 常量时间比较，防止计时侧信道泄漏证书 DER 内容。
                cert_pem_match = _hmac_mod.compare_digest(
                    _cert_der(pem_cert), cert_der
                )

            res.cert_der = cert_der
            res.subject_cn = _cert_subject_cn(cert)
            res.fingerprint = _cert_fingerprint(cert_der)
            res.cert_type = _cert_type(cert)
            res.valid = (
                digest_matches and sig_valid and cert_time_valid and cert_pem_match
            )
        except Exception:  # noqa: BLE001 - 任何错误 ⇒ 该签名者无效
            res.valid = False

        if not res.valid:
            all_valid = False
        results.append(res)

    return (True, all_valid, results)


# ---------------------------------------------------------------------------
# Layer 2：UCX Signing Block
# ---------------------------------------------------------------------------


@dataclass
class _L2Signer:
    """Layer 2 单签名者的验证中间结果。"""

    cert_der: bytes | None = None
    subject_cn: str | None = None
    fingerprint: str | None = None
    cert_type: str | None = None
    valid: bool = False


def _find_eocd(raw: bytes) -> int:
    """
    反向扫描 EOCD（PK\\x05\\x06），返回其偏移；找不到返回 -1。

    与简单的 rfind 不同，此实现额外校验 EOCD 的 comment_length 字段
    与文件末尾的距离一致。这防止 ZIP 注释中嵌入的 PK\\x05\\x06 被误匹配
    （对齐 Go SDK 的 findEOCD 行为，修复审计报告 4.2.2）。
    """
    _EOCD_MIN_LEN = 22
    if len(raw) < _EOCD_MIN_LEN:
        return -1
    sig = b"PK\x05\x06"
    # EOCD 注释最长 65535，故从末尾向前最多扫 22 + 65535 字节。
    max_scan = _EOCD_MIN_LEN + 0xFFFF
    start = len(raw) - _EOCD_MIN_LEN
    lowest = max(0, len(raw) - max_scan)
    for i in range(start, lowest - 1, -1):
        if raw[i:i + 4] == sig:
            # 校验 comment_length 字段与文件末尾的一致性。
            comment_len = struct.unpack_from("<H", raw, i + 20)[0]
            if i + _EOCD_MIN_LEN + comment_len == len(raw):
                return i
    return -1


def _chunked_top_digest(protected: bytes) -> bytes:
    """
    计算受保护内容的分块 BLAKE3 顶层摘要（UCX-FORMAT.md §6.2.2）。

    - 1 MiB 分块；空输入 ⇒ 一个空块。
    - chunk_digest[i] = BLAKE3( 0xA5 ‖ u32_le(len) ‖ chunk )。
    - top = BLAKE3( 0x5A ‖ u32_le(count) ‖ concat(chunk_digests) )。
    """
    size = C.CHUNK_SIZE
    if len(protected) == 0:
        chunks = [b""]
    else:
        chunks = [protected[i:i + size] for i in range(0, len(protected), size)]
    chunk_digests = []
    for c in chunks:
        h = blake3.blake3(
            bytes([C.L2_CHUNK_PREFIX]) + struct.pack("<I", len(c)) + c
        ).digest()
        chunk_digests.append(h)
    top = blake3.blake3(
        bytes([C.L2_TOP_PREFIX])
        + struct.pack("<I", len(chunks))
        + b"".join(chunk_digests)
    ).digest()
    return top


def verify_layer2(raw: bytes) -> tuple[bool, bool, list[_L2Signer]]:
    """
    验证 Layer 2 签名块。

    :param raw: 整个 .ucx 文件的原始字节。
    :returns: (present, all_valid, signers)。block 不存在 ⇒ (False, False, [])。
    """
    try:
        eocd = _find_eocd(raw)
        if eocd < 0:
            return (False, False, [])
        (cd_offset,) = struct.unpack_from("<I", raw, eocd + 16)

        # block 存在的前提：CD 前 16 字节须等于 magic。
        if cd_offset < 16 + 8:
            return (False, False, [])
        if raw[cd_offset - 16:cd_offset] != C.L2_BLOCK_MAGIC:
            return (False, False, [])

        magic_start = cd_offset - 16
        (size_of_block,) = struct.unpack_from("<Q", raw, magic_start - 8)
        block_start = cd_offset - 8 - size_of_block
        if block_start < 0:
            return (False, False, [])
        (leading,) = struct.unpack_from("<Q", raw, block_start)
        if leading != size_of_block:
            return (False, False, [])

        block = raw[block_start:cd_offset]
        block_size = cd_offset - block_start

        # 解析 block：lead u64 | pair_size u64 | pair_id u32 | signers_data | trailing u64 | magic16
        o = 8  # 跳过 leading size_of_block
        (pair_size,) = struct.unpack_from("<Q", block, o)
        o += 8
        (pair_id,) = struct.unpack_from("<I", block, o)
        o += 4
        if pair_id != C.L2_PAIR_ID:
            return (True, False, [])
        # pair_size 必须 >= 4，否则 pair_size - 4 下溢导致切片越界。
        if pair_size < 4:
            return (True, False, [])
        # pair_size 不应超过剩余 block 数据长度（防止畸形数据导致越界读取）。
        signers_data_len = pair_size - 4
        if signers_data_len > block_size:
            return (True, False, [])
        signers_data = block[o:o + signers_data_len]

        # 解析 signers_data（参考实现：单签名者 blob）。
        so = 0
        (sdl,) = struct.unpack_from("<I", signers_data, so)
        so += 4
        signed_data = signers_data[so:so + sdl]
        so += sdl
        (sig_algo,) = struct.unpack_from("<I", signers_data, so)
        so += 4
        (sig_len,) = struct.unpack_from("<I", signers_data, so)
        so += 4
        sig = signers_data[so:so + sig_len]
        so += sig_len
        (pub_len,) = struct.unpack_from("<I", signers_data, so)
        so += 4
        pub_bytes = signers_data[so:so + pub_len]
        so += pub_len

        # 解析 signed_data：digest_algo u32 | digest32 | cert_len u32 | cert_der
        do = 0
        (_digest_algo,) = struct.unpack_from("<I", signed_data, do)
        do += 4
        stored_digest = signed_data[do:do + 32]
        do += 32
        (cert_len,) = struct.unpack_from("<I", signed_data, do)
        do += 4
        cert_der = signed_data[do:do + cert_len]

        res = _L2Signer()
        valid = True

        # a) Ed25519 over signed_data。
        try:
            Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig, signed_data)
            sig_valid = True
        except InvalidSignature:
            sig_valid = False
        valid = valid and sig_valid and (sig_algo == C.SIG_ALGO_ED25519_BLAKE3)

        # b) 重建去除签名块后的原始 ZIP，patch EOCD 的 CD-offset。
        entries = raw[:block_start]
        cd_and_eocd = raw[cd_offset:]
        original = bytearray(entries + cd_and_eocd)
        new_eocd = original.rfind(b"PK\x05\x06")
        # 对 rfind 结果进行额外校验：验证 comment_length 字段与文件末尾的
        # 距离一致，防止 ZIP 注释中嵌入的 PK\x05\x06 被误匹配。
        if new_eocd >= 0:
            _EOCD_MIN = 22
            if new_eocd + _EOCD_MIN <= len(original):
                comment_len = struct.unpack_from("<H", original, new_eocd + 20)[0]
                if new_eocd + _EOCD_MIN + comment_len == len(original):
                    struct.pack_into("<I", original, new_eocd + 16, cd_offset - block_size)
                else:
                    new_eocd = -1  # 误匹配，标记为未找到
            else:
                new_eocd = -1
        protected = bytes(original)
        recomputed = _chunked_top_digest(protected)
        # 常量时间比较，防止计时侧信道泄漏摘要内容。
        digest_matches = _hmac_mod.compare_digest(recomputed, stored_digest)
        valid = valid and digest_matches

        # c) 证书。
        try:
            cert = x509.load_der_x509_certificate(cert_der)
            cert_time_valid = _cert_time_valid(cert)
            res.subject_cn = _cert_subject_cn(cert)
            res.cert_type = _cert_type(cert)
        except Exception:  # noqa: BLE001
            cert_time_valid = False
        valid = valid and cert_time_valid

        res.cert_der = cert_der
        res.fingerprint = _cert_fingerprint(cert_der)
        res.valid = valid

        return (True, valid, [res])
    except Exception:  # noqa: BLE001 - block 存在但解析失败 ⇒ present 且 invalid
        return (True, False, [])


# ---------------------------------------------------------------------------
# 合并：状态判定
# ---------------------------------------------------------------------------


def decide_status(
    l1_present: bool,
    l1_valid: bool,
    l2_present: bool,
    l2_valid: bool,
) -> str:
    """按 UCX-FORMAT.md §6 状态表给出 SignatureStatus。"""
    if not l1_present and not l2_present:
        return SignatureStatus.UNSIGNED
    if l1_present and l2_present:
        # 两层都在：任一失败即 INVALID。
        if l1_valid and l2_valid:
            return SignatureStatus.VERIFIED
        return SignatureStatus.INVALID
    # 仅一层在。
    if l1_present:
        return SignatureStatus.VALID_WITH_WARNINGS if l1_valid else SignatureStatus.INVALID
    # 仅 l2_present
    return SignatureStatus.VALID_WITH_WARNINGS if l2_valid else SignatureStatus.INVALID


def build_signature_result(
    l1_present: bool,
    l1_valid: bool,
    l1_signers: list[_L1Signer],
    l2_present: bool,
    l2_valid: bool,
    l2_signers: list[_L2Signer],
) -> SignatureResult:
    """
    合并 L1/L2 结果为统一 :class:`SignatureResult`。

    按证书指纹把同一签名者的 L1/L2 有效性合并到一条 Signer 记录。
    """
    status = decide_status(l1_present, l1_valid, l2_present, l2_valid)

    # 以指纹为键合并签名者。
    by_fp: dict[str, Signer] = {}
    order: list[str] = []

    for s in l1_signers:
        fp = s.fingerprint or f"l1:{s.signer_id}"
        signer = by_fp.get(fp)
        if signer is None:
            signer = Signer(
                signer_id=s.signer_id,
                subject_cn=s.subject_cn,
                fingerprint=s.fingerprint,
                cert_type=s.cert_type,
            )
            by_fp[fp] = signer
            order.append(fp)
        signer.layer1_valid = s.valid

    for s in l2_signers:
        fp = s.fingerprint or "l2:anon"
        signer = by_fp.get(fp)
        if signer is None:
            signer = Signer(
                signer_id=signer_id_from_cn(s.subject_cn),
                subject_cn=s.subject_cn,
                fingerprint=s.fingerprint,
                cert_type=s.cert_type,
            )
            by_fp[fp] = signer
            order.append(fp)
        signer.layer2_valid = s.valid
        # 补全可能缺失的元数据。
        if signer.subject_cn is None:
            signer.subject_cn = s.subject_cn
        if signer.cert_type is None:
            signer.cert_type = s.cert_type

    signers = [by_fp[fp] for fp in order]

    return SignatureResult(
        status=status,
        layer1_present=l1_present,
        layer1_valid=l1_valid,
        layer2_present=l2_present,
        layer2_valid=l2_valid,
        signers=signers,
    )


def signer_id_from_cn(cn: str | None) -> str:
    """L2 没有显式 signer_id 时，用 CN 作为后备标识。"""
    return cn or "UNKNOWN"
