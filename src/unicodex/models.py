# SPDX-License-Identifier: MIT OR Apache-2.0
"""
models.py —— Unicodex SDK 数据模型（Data model）。

按 SDK-API.md §3 定义所有公开数据结构。字段名采用 Python 惯用的
``snake_case``（见 §2 命名映射），与契约中语言中立的 camelCase 一一对应，
例如 ``ucxId`` -> ``ucx_id``、``schemaVersion`` -> ``schema_version``。

设计原则（SDK-API.md §1.2）：
- 解析永不因未知字段失败：每个模型保留 ``raw`` 字段（原始已解析 dict），
  便于前向兼容尚未建模的字段。
- 缺失的可选字段返回 ``None``，不报错。

所有模型用 ``@dataclass`` 实现，仅承载数据，不含 I/O 逻辑。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


# ---------------------------------------------------------------------------
# Codex（metadata/codex.json）相关
# ---------------------------------------------------------------------------


@dataclass
class Title:
    """作品标题（codex.json ``title``）。``main`` 必填，其余可选。"""

    main: str
    subtitle: Optional[str] = None
    original: Optional[str] = None
    short: Optional[str] = None


@dataclass
class Creator:
    """创作者（codex.json ``creators[]``）。``name``/``role`` 必填。"""

    name: str
    role: str
    signature_ref: Optional[str] = None  # 关联 META-INF/signatures/{SIGNER}


@dataclass
class Identifier:
    """标识符（codex.json ``identifier``）。``ucx_id`` 必填。"""

    ucx_id: str  # 形如 "urn:ucx:{uuidv4}"
    isbn: Optional[str] = None
    issn: Optional[str] = None
    doi: Optional[str] = None
    custom: Optional[dict[str, str]] = None


@dataclass
class Series:
    """系列信息（codex.json ``series``）。"""

    name: str
    index: Optional[int] = None
    total: Optional[int] = None


@dataclass
class Publisher:
    """出版者（codex.json ``publisher``）。"""

    name: str
    imprint: Optional[str] = None
    signature_ref: Optional[str] = None


@dataclass
class Description:
    """作品简介（codex.json ``description``）。所有字段可选。"""

    short: Optional[str] = None
    long: Optional[str] = None


@dataclass
class Rights:
    """权利与许可声明（codex.json ``rights``）。所有字段可选。"""

    statement: Optional[str] = None
    license: Optional[str] = None


@dataclass
class Dates:
    """ISO-8601 日期集合（codex.json ``dates``）。所有字段可选。"""

    created: Optional[str] = None
    published: Optional[str] = None
    modified: Optional[str] = None


@dataclass
class Rating:
    """分级信息（codex.json ``rating``）。``system`` 和 ``value`` 必填（若 Rating 对象存在）。"""

    system: str
    value: str


@dataclass
class FileVersion:
    """文件级版本信息（codex.json ``file_version``）。所有字段可选。"""

    version: Optional[str] = None
    revision: Optional[int] = None
    released_at: Optional[str] = None
    changelog: Optional[str] = None


@dataclass
class Codex:
    """
    作品元数据（metadata/codex.json，对齐 SDK-API.md §3 的 ``Codex``）。

    必填：``ucx_id``、``title``、``creators``(>=1)、``language``、
    ``identifier``、``schema_version``。其余可选字段缺失时为 ``None``。
    ``raw`` 保留原始 dict 以便访问未建模字段。
    """

    ucx_id: str
    title: Title
    creators: list[Creator]
    language: str  # BCP-47
    identifier: Identifier
    schema_version: str  # = codex.json "version"
    raw: dict[str, Any] = field(default_factory=dict)

    series: Optional[Series] = None
    publisher: Optional[Publisher] = None
    genre: Optional[list[str]] = None
    tags: Optional[list[str]] = None
    status: Optional[str] = None  # ongoing|completed|hiatus|abandoned|draft
    word_count: Optional[int] = None
    description: Optional[Description] = None
    rights: Optional[Rights] = None
    dates: Optional[Dates] = None
    cover: Optional[str] = None
    rating: Optional[Rating] = None
    file_version: Optional[FileVersion] = None


# ---------------------------------------------------------------------------
# Structure（content/struct.json）相关
# ---------------------------------------------------------------------------


@dataclass
class StructureNode:
    """
    内容树节点（递归，对齐 SDK-API.md §3 的 ``StructureNode``）。

    leaf 节点有 ``file`` 无 ``children``；container 节点有 ``children`` 无
    ``file``。``title`` 是唯一必填字段。``encryption`` 仅在 leaf 上有意义。
    """

    title: str
    file: Optional[str] = None  # 相对 content/ 的路径
    children: Optional[list["StructureNode"]] = None
    type: Optional[str] = None  # JSON key "type"（Rust field node_type）
    id: Optional[str] = None
    name: Optional[str] = None
    style: Optional[str] = None
    encryption: Optional[dict[str, Any]] = None
    raw: dict[str, Any] = field(default_factory=dict)

    def is_leaf(self) -> bool:
        """是否为叶子节点（有 file、无 children）。"""
        return self.file is not None and not self.children


@dataclass
class Structure:
    """内容结构（content/struct.json，对齐 SDK-API.md §3 的 ``Structure``）。"""

    schema_version: str  # = struct.json "version"
    nodes: list[StructureNode]
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class Chapter:
    """chapters() 扁平化后的叶子章节（对齐 SDK-API.md §3 的 ``Chapter``）。"""

    title: str
    file: str   # 相对 content/，如 "chapter-001.md"
    path: str   # 归档内绝对路径 "content/{file}"


# ---------------------------------------------------------------------------
# Manifest（META-INF/MANIFEST.MF）相关
# ---------------------------------------------------------------------------


@dataclass
class ManifestEntry:
    """
    MANIFEST 中的单条文件记录（对齐 SDK-API.md §3 的 ``ManifestEntry``）。

    ``digest`` 是原始 BLAKE3 哈希的 **Base64-standard(padded)** 编码，不是 hex。
    """

    name: str          # 归档相对路径
    size: int          # 存储（密文，若加密）字节数
    digest: str        # Base64-standard(padded) 的原始哈希
    encrypted: bool = False
    original_size: Optional[int] = None  # 仅加密条目


@dataclass
class Manifest:
    """文件哈希清单（对齐 SDK-API.md §3 的 ``Manifest``）。"""

    manifest_version: str    # "1.0"
    ucx_version: str         # "1.0"
    hash_algorithm: str      # "BLAKE3"|"SHA256"|"SHA512"
    entries: list[ManifestEntry]
    created_by: Optional[str] = None


# ---------------------------------------------------------------------------
# 完整性结果（IntegrityResult）相关
# ---------------------------------------------------------------------------


@dataclass
class IntegrityEntry:
    """单条文件的完整性比对结果。"""

    name: str
    expected: str  # manifest 中的 Base64 digest
    actual: str    # 重新计算得到的 Base64 digest
    valid: bool


@dataclass
class IntegrityResult:
    """verifyIntegrity() 的整体结果。``valid`` 当且仅当所有条目均通过。"""

    valid: bool
    entries: list[IntegrityEntry]


# ---------------------------------------------------------------------------
# 签名结果（SignatureResult）相关
# ---------------------------------------------------------------------------


# SignatureStatus 枚举值（对齐 SDK-API.md §3 的 ``SignatureStatus``）。
# 使用模块级字符串常量而非 enum，保持与契约名一致且易于断言。
class SignatureStatus:
    """签名状态枚举。值与 SDK-API.md §3 的枚举名一致。"""

    UNSIGNED = "UNSIGNED"
    VERIFIED = "VERIFIED"
    VALID_WITH_WARNINGS = "VALID_WITH_WARNINGS"
    INVALID = "INVALID"


@dataclass
class Signer:
    """单个签名者的验证结果（对齐 SDK-API.md §3 的 ``Signer``）。"""

    signer_id: str  # 来自 {SIGNER}.SF 文件名 stem
    subject_cn: Optional[str] = None
    fingerprint: Optional[str] = None  # lowercase-hex BLAKE3(cert_der)，64 hex
    cert_type: Optional[str] = None    # "self-signed" | "ca-issued"
    layer1_valid: bool = False
    layer2_valid: bool = False


@dataclass
class SignatureResult:
    """verifySignatures() 的整体结果（对齐 SDK-API.md §3）。"""

    status: str  # SignatureStatus.*
    layer1_present: bool
    layer1_valid: bool
    layer2_present: bool
    layer2_valid: bool
    signers: list[Signer]


# ---------------------------------------------------------------------------
# 能力声明（Capabilities）
# ---------------------------------------------------------------------------


@dataclass
class Capabilities:
    """
    本 SDK 实际达到的能力分级（对齐 SDK-API.md §7）。

    ``parse`` 恒为 True；其余字段如实声明，禁止伪造。
    """

    parse: bool
    integrity: bool
    verify_signatures: bool
    decrypt_direct_key: bool
    decrypt_passphrase: bool
    algorithms: list[str]  # 实际支持的算法子集
    kdfs: list[str]        # 实际支持的 KDF 子集
