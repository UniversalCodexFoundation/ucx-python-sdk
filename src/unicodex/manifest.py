# SPDX-License-Identifier: MIT OR Apache-2.0
"""
manifest.py —— META-INF/MANIFEST.MF 文本解析（MANIFEST parsing）。

实现 UCX-FORMAT.md §3 的 MANIFEST.MF 文本格式：RFC-822-ish，区段以空行
(``\n\n``) 分隔，行格式 ``Key: Value``（解析器在第一个 ``": "``——冒号后跟
一个空格——处切分）。

关键正确性点：
- digest 值是原始 BLAKE3 哈希的 Base64-standard(padded) 编码，本模块只负责
  把字符串原样存进 ManifestEntry.digest，比对在 integrity.py 完成。
- 第一个区段是主区段（Main section），其后每个区段是一个文件条目。
"""

from __future__ import annotations

from .errors import ParseError
from .models import Manifest, ManifestEntry


def _split_sections(text: str) -> list[list[str]]:
    """
    把 MANIFEST 文本切分为区段，每个区段是若干非空行的列表。

    区段以空行分隔。我们对行做规范化：去掉每行尾随的 ``\r``（兼容 CRLF），
    空行作为区段分隔符。
    """
    sections: list[list[str]] = []
    current: list[str] = []
    for raw_line in text.split("\n"):
        line = raw_line.rstrip("\r")  # 兼容 CRLF
        if line == "":
            # 空行：结束当前区段（若非空）。
            if current:
                sections.append(current)
                current = []
            continue
        current.append(line)
    if current:
        sections.append(current)
    return sections


def _parse_attrs(lines: list[str]) -> dict[str, str]:
    """
    把一组 ``Key: Value`` 行解析为字典。

    按 UCX-FORMAT.md §3.1，切分点是第一个 ``": "``（冒号 + 空格）。
    不满足该格式的行被忽略（宽松解析，前向兼容）。
    """
    attrs: dict[str, str] = {}
    for line in lines:
        idx = line.find(": ")
        if idx < 0:
            # 没有 ": " 分隔符的行：跳过（宽松）。
            continue
        key = line[:idx]
        value = line[idx + 2:]
        attrs[key] = value
    return attrs


def parse_manifest(data: bytes) -> Manifest:
    """
    解析 MANIFEST.MF 字节为 :class:`Manifest`。

    :param data: MANIFEST.MF 的完整原始字节（UTF-8）。
    :raises ParseError: 缺少必填字段或区段时。
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:  # pragma: no cover - 异常路径
        raise ParseError(f"MANIFEST.MF 不是合法 UTF-8: {exc}") from exc

    sections = _split_sections(text)
    if not sections:
        raise ParseError("MANIFEST.MF 为空或无有效区段")

    # 第一个区段 = 主区段（Main section）。
    main = _parse_attrs(sections[0])

    manifest_version = main.get("Manifest-Version")
    ucx_version = main.get("UCX-Version")
    hash_algorithm = main.get("Hash-Algorithm")

    if manifest_version is None:
        raise ParseError("MANIFEST 主区段缺少 Manifest-Version")
    if ucx_version is None:
        raise ParseError("MANIFEST 主区段缺少 UCX-Version")
    if hash_algorithm is None:
        raise ParseError("MANIFEST 主区段缺少 Hash-Algorithm")

    # 摘要头名形如 "{ALGO}-Digest"，例如 "BLAKE3-Digest"。
    digest_key = f"{hash_algorithm}-Digest"

    entries: list[ManifestEntry] = []
    # 其余区段：每个区段一个文件条目。
    for sec in sections[1:]:
        attrs = _parse_attrs(sec)
        name = attrs.get("Name")
        if name is None:
            # 没有 Name 的区段不是文件条目，跳过。
            continue
        size_str = attrs.get("Size")
        digest = attrs.get(digest_key)
        if size_str is None or digest is None:
            raise ParseError(f"MANIFEST 条目 {name!r} 缺少 Size 或 {digest_key}")
        try:
            size = int(size_str)
        except ValueError as exc:
            raise ParseError(f"MANIFEST 条目 {name!r} 的 Size 非法: {size_str!r}") from exc

        # 仅当 Encrypted: true 时存在；其它情况视为未加密。
        encrypted = attrs.get("Encrypted", "").strip().lower() == "true"
        original_size: int | None = None
        if encrypted:
            os_str = attrs.get("Original-Size")
            if os_str is not None:
                try:
                    original_size = int(os_str)
                except ValueError:
                    original_size = None

        entries.append(
            ManifestEntry(
                name=name,
                size=size,
                digest=digest,
                encrypted=encrypted,
                original_size=original_size,
            )
        )

    return Manifest(
        manifest_version=manifest_version,
        ucx_version=ucx_version,
        hash_algorithm=hash_algorithm,
        created_by=main.get("Created-By"),
        entries=entries,
    )
