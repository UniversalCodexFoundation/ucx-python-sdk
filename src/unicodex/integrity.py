# SPDX-License-Identifier: MIT OR Apache-2.0
"""
integrity.py —— BLAKE3 完整性校验（Integrity verification）。

实现 UCX-FORMAT.md §5：对每个 MANIFEST 条目，读取其解压字节，计算
BLAKE3 → 32 原始字节 → 标准 Base64(padded)，与 manifest 中的 digest
字符串比对。

关键正确性点：digest 是 Base64-standard(padded) 而非 hex（UCX-FORMAT.md §3.2）。
对 codex.json/struct.json，"精确字节" 包含 builder 追加的尾随 ``\n``，但本 SDK
直接对 ZIP 解压后的字节计算，无需特殊处理。
"""

from __future__ import annotations

import base64
import hmac
from typing import Callable

import blake3

from .models import IntegrityEntry, IntegrityResult, Manifest


def blake3_base64(data: bytes) -> str:
    """计算 ``Base64-standard(padded)( BLAKE3(data) )``，返回 44 字符串。"""
    raw = blake3.blake3(data).digest()  # 32 原始字节
    return base64.standard_b64encode(raw).decode("ascii")


def verify_integrity(
    manifest: Manifest,
    read_entry: Callable[[str], bytes],
) -> IntegrityResult:
    """
    对 manifest 中每个条目执行完整性校验。

    :param manifest: 已解析的 MANIFEST。
    :param read_entry: 回调，给定归档相对路径返回该条目的解压字节。
                       若条目缺失，回调可抛异常；此处捕获并标记为 invalid。
    :returns: :class:`IntegrityResult`，``valid`` 当且仅当全部条目通过。
    """
    entries: list[IntegrityEntry] = []
    all_valid = True

    for entry in manifest.entries:
        expected = entry.digest
        try:
            data = read_entry(entry.name)
            actual = blake3_base64(data)
        except Exception:  # noqa: BLE001 - 缺失/读取失败一律记为 invalid
            actual = ""
        # 使用常量时间比较，防止计时侧信道泄漏摘要信息。
        valid = hmac.compare_digest(actual, expected)
        if not valid:
            all_valid = False
        entries.append(
            IntegrityEntry(
                name=entry.name,
                expected=expected,
                actual=actual,
                valid=valid,
            )
        )

    return IntegrityResult(valid=all_valid, entries=entries)
