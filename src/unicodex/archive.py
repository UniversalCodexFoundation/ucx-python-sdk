# SPDX-License-Identifier: MIT OR Apache-2.0
"""
archive.py —— UcxArchive 主句柄与公开操作（Open / parse / read / verify）。

实现 SDK-API.md §4 的全部只读操作：
- open / open_bytes：读文件 → 校验 ZIP magic@0 → 校验 mimetype → 解析
  codex/struct/manifest。
- codex / structure / manifest / chapters / list_files。
- read_chapter / read_chapter_text / is_chapter_encrypted。
- verify_integrity / verify_signatures。
- 便捷解密：read_chapter_decrypted_with_key / ...with_passphrase。

ZIP 解析使用标准库 ``zipfile``，但 ZIP magic@0 与 mimetype 检查直接作用于
原始字节，以满足 UCX-FORMAT.md §1/§2.1 的严格要求（拒绝 trailing-EOCD-only
ZIP，要求 mimetype 为第一条目）。
"""

from __future__ import annotations

import io
import json
import re
import unicodedata
import zipfile
from typing import Optional

from . import constants as C
from . import crypto, signature
from .errors import InvalidFormat, IoError, NotFound, ParseError
from .integrity import verify_integrity
from .jsonmodel import flatten_chapters, parse_codex, parse_structure
from .manifest import parse_manifest
from .models import (
    Chapter,
    Codex,
    IntegrityResult,
    Manifest,
    SignatureResult,
    Structure,
)

# {SIGNER} 命名约束：[A-Z0-9_]{1,32}。
_SIGNER_RE = re.compile(r"^[A-Z0-9_]{1,32}$")

# ---------------------------------------------------------------------------
# Zip-Slip 路径安全验证（UCX-FORMAT.md Security Requirements section 3）
# ---------------------------------------------------------------------------

# Windows 保留设备名（大写形式），在 ZIP 条目路径的任何段中都不允许出现。
# 匹配规则：段名去掉扩展名后（如 "CON.txt" 的 stem 为 "CON"）仍然命中也被拒绝。
_WINDOWS_RESERVED: frozenset[str] = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})


def validate_safe_path(path: str) -> None:
    """
    验证 ZIP 条目名是否为安全的相对路径。

    实现对齐 Rust ucx-types/src/path_safety.rs::validate_safe_relative_path。
    拒绝以下路径：
      1. 空字符串
      2. 任何码点 < 0x20 的控制字符（包括 NUL）
      3. 含反斜杠 '\\\\'
      4. 以 '/' 开头（POSIX 绝对路径）
      5. 第二个字符为 ':' 且第一个字符是 ASCII 字母（Windows 驱动器前缀如 "C:/"）
      6. 任何段（按 '/' 切分）为 ".."（父目录遍历）
      7. 任何段匹配 Windows 保留设备名（不区分大小写；去掉扩展名后再匹配）
      8. 任何段以 '.' 或 ' ' 结尾（但单独的 "." 段被允许）

    对每个 ZIP 条目名调用此函数，不通过则拒绝整个归档。

    :raises InvalidFormat: 路径不安全。
    """
    # 规则 1：拒绝空字符串。
    if not path:
        raise InvalidFormat("路径为空")

    # 规则 2：拒绝包含控制字符（码点 < 0x20）的路径。
    for ch in path:
        if ord(ch) < 0x20:
            raise InvalidFormat(f"路径含控制字符 U+{ord(ch):04X}")

    # 规则 3：拒绝含反斜杠的路径。
    if "\\" in path:
        raise InvalidFormat("路径含反斜杠")

    # 规则 4：拒绝以 '/' 开头的绝对路径。
    if path.startswith("/"):
        raise InvalidFormat("路径以 '/' 开头（绝对路径）")

    # 规则 5：拒绝 Windows 驱动器前缀（如 "C:/"）。
    if len(path) >= 2 and path[1] == ":":
        first = path[0]
        if first.isascii() and first.isalpha():
            raise InvalidFormat("路径含 Windows 驱动器前缀")

    # 按 '/' 切分为段，逐段校验。
    segments = path.split("/")
    for seg in segments:
        # 空段（如路径含 "//"）可忽略（ZIP 规范允许）。
        if not seg:
            continue

        # 规则 6：拒绝 ".." 段（父目录遍历）。
        if seg == "..":
            raise InvalidFormat("路径含 '..' 遍历段")

        # 规则 7：Windows 保留设备名（不区分大小写）。
        upper = seg.upper()
        if upper in _WINDOWS_RESERVED:
            raise InvalidFormat(f"路径段 {seg!r} 是 Windows 保留设备名")
        # 去掉扩展名后再检查（如 "CON.txt" 的 stem 为 "CON"）。
        dot_idx = upper.rfind(".")
        if dot_idx > 0:
            stem = upper[:dot_idx]
            if stem in _WINDOWS_RESERVED:
                raise InvalidFormat(
                    f"路径段 {seg!r}（stem {stem!r}）是 Windows 保留设备名"
                )

        # 规则 8：段以 '.' 或 ' ' 结尾（但单独的 "." 被允许）。
        if seg != ".":
            if seg.endswith(".") or seg.endswith(" "):
                raise InvalidFormat(f"路径段 {seg!r} 以 '.' 或空格结尾")


class UcxArchive:
    """
    已打开的 .ucx 归档句柄（对齐 SDK-API.md §3 的 ``UcxArchive``）。

    构造时已解析 codex / structure / manifest；章节字节按需懒读取。
    请通过 :func:`open` 或 :func:`open_bytes` 创建实例。

    支持 context manager 协议::

        with unicodex.open("my.ucx") as arc:
            print(arc.codex.title.main)
        # arc.close() 已被自动调用
    """

    def __init__(
        self,
        data: bytes,
        codex: Codex,
        structure: Structure,
        manifest: Manifest,
        file_path: Optional[str] = None,
    ) -> None:
        # 原始字节（Layer 2 验签需要按字节定位签名块）。
        self._data = data
        self._zip = zipfile.ZipFile(io.BytesIO(data))
        self.codex = codex
        self.structure = structure
        self.manifest = manifest
        self.file_path = file_path

    # ------------------------------------------------------------------
    # Context manager 协议（__enter__ / __exit__）
    # ------------------------------------------------------------------

    def __enter__(self) -> "UcxArchive":
        """进入 context manager，返回自身。"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:  # type: ignore[type-arg]
        """退出 context manager，关闭归档释放资源。"""
        self.close()

    def close(self) -> None:
        """
        关闭归档，释放内部引用以便 GC 回收内存。

        此方法幂等：多次调用是安全的。
        """
        if self._zip is not None:
            try:
                self._zip.close()
            except Exception:  # noqa: BLE001 - 关闭时忽略错误
                pass
            self._zip = None  # type: ignore[assignment]
        self._data = b""

    # ------------------------------------------------------------------
    # 内部：ZIP 条目读取
    # ------------------------------------------------------------------

    def _read_raw(self, name: str) -> bytes:
        """读取归档内某条目的解压字节；缺失抛 NotFound。"""
        try:
            return self._zip.read(name)
        except KeyError as exc:
            raise NotFound(f"归档内不存在条目 {name!r}") from exc

    # ------------------------------------------------------------------
    # §4.2 元数据与结构 / 列表
    # ------------------------------------------------------------------

    def chapters(self) -> list[Chapter]:
        """深度优先扁平化所有 leaf 章节，按文档顺序。"""
        result: list[Chapter] = []
        for node in flatten_chapters(self.structure):
            assert node.file is not None  # is_leaf 保证
            result.append(
                Chapter(
                    title=node.title,
                    file=node.file,
                    path=f"content/{node.file}",
                )
            )
        return result

    def list_files(self) -> list[str]:
        """归档内全部条目名（按 ZIP 中央目录顺序）。"""
        return self._zip.namelist()

    # ------------------------------------------------------------------
    # §4.3 章节读取
    # ------------------------------------------------------------------

    def read_chapter(self, file: str) -> bytes:
        """读 content/{file} 的原始字节（可能是 UCXE 密文）。"""
        return self._read_raw(f"content/{file}")

    def read_chapter_text(self, file: str) -> str:
        """read_chapter 的 UTF-8 解码便捷方法。"""
        return self.read_chapter(file).decode("utf-8")

    def is_chapter_encrypted(self, file: str) -> bool:
        """content/{file} 前 4 字节是否等于 UCXE magic。"""
        data = self.read_chapter(file)
        return crypto.is_ucxe(data)

    # ------------------------------------------------------------------
    # §4.4 完整性校验
    # ------------------------------------------------------------------

    def verify_integrity(self) -> IntegrityResult:
        """对每个 manifest 条目执行 BLAKE3 → Base64 → 比对。"""
        return verify_integrity(self.manifest, self._read_raw)

    # ------------------------------------------------------------------
    # §4.5 签名验证
    # ------------------------------------------------------------------

    def verify_signatures(self) -> SignatureResult:
        """Layer1(SF/EC Ed25519) + Layer2(签名块 Ed25519)，按 UCX-FORMAT §6。"""
        names = set(self._zip.namelist())

        # 收集 Layer 1 签名者文件。
        signer_files: dict[str, dict[str, bytes]] = {}
        for name in names:
            if name.startswith("META-INF/signatures/") and name.endswith(".SF"):
                stem = name[len("META-INF/signatures/"):-len(".SF")]
                if not _SIGNER_RE.match(stem):
                    continue
                ec_name = f"META-INF/signatures/{stem}.EC"
                pem_name = f"META-INF/certs/{stem}.cert.pem"
                if ec_name not in names:
                    continue
                files: dict[str, bytes] = {
                    "sf": self._zip.read(name),
                    "ec": self._zip.read(ec_name),
                }
                if pem_name in names:
                    files["pem"] = self._zip.read(pem_name)
                signer_files[stem] = files

        manifest_bytes = b""
        if "META-INF/MANIFEST.MF" in names:
            manifest_bytes = self._zip.read("META-INF/MANIFEST.MF")

        l1_present, l1_valid, l1_signers = signature.verify_layer1(
            signer_files, manifest_bytes
        )
        l2_present, l2_valid, l2_signers = signature.verify_layer2(self._data)

        return signature.build_signature_result(
            l1_present, l1_valid, l1_signers,
            l2_present, l2_valid, l2_signers,
        )

    # ------------------------------------------------------------------
    # §4.6 便捷解密
    # ------------------------------------------------------------------

    def read_chapter_decrypted_with_key(self, file: str, key: bytes) -> bytes:
        """
        读 content/{file} 并用直接密钥解密。

        若章节不是 UCXE 加密容器（前 4 字节不等于 UCXE magic），
        直接返回原始字节而非抛出 DecryptionError。
        这与 Rust 参考实现行为一致：非加密章节应当可通过此便捷方法无障碍读取。
        """
        data = self.read_chapter(file)
        if not crypto.is_ucxe(data):
            # 非加密章节直接返回原始字节。
            return data
        return crypto.decrypt_with_key(data, key)

    def read_chapter_decrypted_with_passphrase(self, file: str, passphrase: str) -> bytes:
        """
        读 content/{file} 并用口令解密。

        若章节不是 UCXE 加密容器（前 4 字节不等于 UCXE magic），
        直接返回原始字节而非抛出 DecryptionError。
        这与 Rust 参考实现行为一致：非加密章节应当可通过此便捷方法无障碍读取。
        """
        data = self.read_chapter(file)
        if not crypto.is_ucxe(data):
            # 非加密章节直接返回原始字节。
            return data
        return crypto.decrypt_with_passphrase(data, passphrase)


# ---------------------------------------------------------------------------
# §4.1 打开与解析
# ---------------------------------------------------------------------------


def _parse_archive_bytes(data: bytes, file_path: Optional[str]) -> UcxArchive:
    """从内存字节构造 UcxArchive，执行全部格式校验与解析。"""
    # 1) ZIP magic 必须在 offset 0（拒绝 trailing-EOCD-only ZIP）。
    if len(data) < 4 or data[:4] != C.ZIP_MAGIC:
        raise InvalidFormat("不是 .ucx：ZIP 本地文件头魔数不在偏移 0")

    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise InvalidFormat(f"非法 ZIP 归档: {exc}") from exc

    infos = zf.infolist()
    if not infos:
        raise InvalidFormat("空 ZIP 归档")

    # 1b) Zip-Slip 路径安全验证：对每个 ZIP 条目名调用 validate_safe_path，
    #     拒绝包含路径遍历、控制字符、Windows 保留名等恶意条目名的归档
    #    （UCX-FORMAT.md Security Requirements section 3，
    #     对齐 Rust ucx-types/src/path_safety.rs）。
    for info in infos:
        validate_safe_path(info.filename)

    # 2) mimetype 必须是第一个条目，trim 后等于 MIMETYPE。
    first = infos[0]
    if first.filename != "mimetype":
        raise InvalidFormat("第一个 ZIP 条目不是 mimetype")
    mimetype_bytes = zf.read("mimetype")
    if mimetype_bytes.decode("utf-8", errors="replace").strip() != C.MIMETYPE:
        raise InvalidFormat("mimetype 内容不符")

    # 3) 解析 MANIFEST，拒绝 MAJOR > 1。
    try:
        manifest_bytes = zf.read("META-INF/MANIFEST.MF")
    except KeyError as exc:
        raise InvalidFormat("缺少 META-INF/MANIFEST.MF") from exc
    manifest = parse_manifest(manifest_bytes)

    major = _major_version(manifest.ucx_version)
    if major > C.SUPPORTED_UCX_MAJOR:
        raise InvalidFormat(f"不支持的 UCX 主版本 {major}（> {C.SUPPORTED_UCX_MAJOR}）")

    # 4) 解析 codex.json / struct.json。
    try:
        codex_bytes = zf.read("metadata/codex.json")
    except KeyError as exc:
        raise InvalidFormat("缺少 metadata/codex.json") from exc
    try:
        struct_bytes = zf.read("content/struct.json")
    except KeyError as exc:
        raise InvalidFormat("缺少 content/struct.json") from exc

    try:
        codex_obj = json.loads(codex_bytes.decode("utf-8"))
        struct_obj = json.loads(struct_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ParseError(f"JSON 解析失败: {exc}") from exc

    codex = parse_codex(codex_obj)
    structure = parse_structure(struct_obj)

    return UcxArchive(data, codex, structure, manifest, file_path)


def _major_version(version: str) -> int:
    """从 "1.0" 形式的版本字符串取 MAJOR 整数。"""
    head = version.split(".", 1)[0].strip()
    try:
        return int(head)
    except ValueError as exc:
        raise InvalidFormat(f"非法 UCX-Version: {version!r}") from exc


def open(path: str) -> UcxArchive:  # noqa: A001 - 契约要求的操作名
    """
    打开磁盘上的 .ucx 文件并解析。

    失败抛 :class:`InvalidFormat`（非 ZIP / mimetype 不符 / MAJOR>1）、
    :class:`ParseError`（JSON/MANIFEST 解析失败）或 :class:`IoError`。
    """
    try:
        with __import__("builtins").open(path, "rb") as f:
            data = f.read()
    except OSError as exc:
        raise IoError(f"读取文件失败: {exc}") from exc
    return _parse_archive_bytes(data, file_path=path)


def open_bytes(data: bytes) -> UcxArchive:
    """从内存字节打开并解析 .ucx（同 :func:`open`，输入为字节）。"""
    return _parse_archive_bytes(bytes(data), file_path=None)
