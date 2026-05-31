# SPDX-License-Identifier: MIT OR Apache-2.0
"""
jsonmodel.py —— codex.json / struct.json 的宽松反序列化。

实现 UCX-FORMAT.md §4 的 JSON 模型。遵循 SDK-API.md §1.2：解析永不因未知
字段失败，缺失可选字段返回 None。每个模型保留 ``raw`` 原始 dict。

This module converts the parsed JSON dicts into the typed data models, ignoring
unknown keys and tolerating missing optional fields.
"""

from __future__ import annotations

from typing import Any

from .errors import ParseError
from .models import (
    Codex,
    Creator,
    Dates,
    Description,
    FileVersion,
    Identifier,
    Publisher,
    Rating,
    Rights,
    Series,
    Structure,
    StructureNode,
    Title,
)


def _require(obj: dict[str, Any], key: str, ctx: str) -> Any:
    """取必填字段，缺失则抛 ParseError。"""
    if key not in obj:
        raise ParseError(f"{ctx} 缺少必填字段 {key!r}")
    return obj[key]


def parse_codex(obj: dict[str, Any]) -> Codex:
    """
    把 codex.json 解析后的 dict 转为 :class:`Codex`。

    必填字段：version、identifier(.ucx_id)、title(.main)、creators(>=1)、
    language。未知字段保留在 ``raw`` 中。
    """
    if not isinstance(obj, dict):
        raise ParseError("codex.json 顶层不是 JSON 对象")

    schema_version = _require(obj, "version", "codex.json")

    # identifier
    ident_obj = _require(obj, "identifier", "codex.json")
    if not isinstance(ident_obj, dict):
        raise ParseError("codex.json identifier 不是对象")
    ucx_id = _require(ident_obj, "ucx_id", "codex.json identifier")
    identifier = Identifier(
        ucx_id=ucx_id,
        isbn=ident_obj.get("isbn"),
        issn=ident_obj.get("issn"),
        doi=ident_obj.get("doi"),
        custom=ident_obj.get("custom"),
    )

    # title
    title_obj = _require(obj, "title", "codex.json")
    if not isinstance(title_obj, dict):
        raise ParseError("codex.json title 不是对象")
    title = Title(
        main=_require(title_obj, "main", "codex.json title"),
        subtitle=title_obj.get("subtitle"),
        original=title_obj.get("original"),
        short=title_obj.get("short"),
    )

    # creators (>=1)
    creators_obj = _require(obj, "creators", "codex.json")
    if not isinstance(creators_obj, list) or len(creators_obj) < 1:
        raise ParseError("codex.json creators 必须为非空数组")
    creators: list[Creator] = []
    for c in creators_obj:
        if not isinstance(c, dict):
            raise ParseError("codex.json creators 元素不是对象")
        creators.append(
            Creator(
                name=_require(c, "name", "codex.json creators[]"),
                role=_require(c, "role", "codex.json creators[]"),
                signature_ref=c.get("signature_ref"),
            )
        )

    language = _require(obj, "language", "codex.json")

    # 可选：series
    series = None
    if isinstance(obj.get("series"), dict):
        s = obj["series"]
        if "name" in s:
            series = Series(name=s["name"], index=s.get("index"), total=s.get("total"))

    # 可选：publisher
    publisher = None
    if isinstance(obj.get("publisher"), dict):
        p = obj["publisher"]
        if "name" in p:
            publisher = Publisher(
                name=p["name"],
                imprint=p.get("imprint"),
                signature_ref=p.get("signature_ref"),
            )

    # 可选：description -> Description dataclass
    description = None
    if isinstance(obj.get("description"), dict):
        d = obj["description"]
        description = Description(
            short=d.get("short"),
            long=d.get("long"),
        )

    # 可选：rights -> Rights dataclass
    rights = None
    if isinstance(obj.get("rights"), dict):
        r = obj["rights"]
        rights = Rights(
            statement=r.get("statement"),
            license=r.get("license"),
        )

    # 可选：dates -> Dates dataclass
    dates = None
    if isinstance(obj.get("dates"), dict):
        dt = obj["dates"]
        dates = Dates(
            created=dt.get("created"),
            published=dt.get("published"),
            modified=dt.get("modified"),
        )

    # 可选：rating -> Rating dataclass（system 和 value 在 Rating 存在时必填）
    rating = None
    if isinstance(obj.get("rating"), dict):
        rt = obj["rating"]
        if "system" in rt and "value" in rt:
            rating = Rating(
                system=rt["system"],
                value=rt["value"],
            )

    # 可选：file_version -> FileVersion dataclass
    file_version = None
    if isinstance(obj.get("file_version"), dict):
        fv = obj["file_version"]
        file_version = FileVersion(
            version=fv.get("version"),
            revision=fv.get("revision"),
            released_at=fv.get("released_at"),
            changelog=fv.get("changelog"),
        )

    return Codex(
        ucx_id=ucx_id,
        title=title,
        creators=creators,
        language=language,
        identifier=identifier,
        schema_version=schema_version,
        raw=obj,
        series=series,
        publisher=publisher,
        genre=obj.get("genre"),
        tags=obj.get("tags"),
        status=obj.get("status"),
        word_count=obj.get("word_count"),
        description=description,
        rights=rights,
        dates=dates,
        cover=obj.get("cover"),
        rating=rating,
        file_version=file_version,
    )


def _parse_node(obj: dict[str, Any]) -> StructureNode:
    """递归解析单个 StructureNode。``title`` 是唯一必填字段。"""
    if not isinstance(obj, dict):
        raise ParseError("struct.json 节点不是对象")
    title = _require(obj, "title", "struct.json node")

    children = None
    if isinstance(obj.get("children"), list):
        children = [_parse_node(child) for child in obj["children"]]

    return StructureNode(
        title=title,
        file=obj.get("file"),
        children=children,
        type=obj.get("type"),
        id=obj.get("id"),
        name=obj.get("name"),
        style=obj.get("style"),
        encryption=obj.get("encryption"),
        raw=obj,
    )


def parse_structure(obj: dict[str, Any]) -> Structure:
    """
    把 struct.json 解析后的 dict 转为 :class:`Structure`。

    必填：version、structure(数组)。节点递归解析。
    """
    if not isinstance(obj, dict):
        raise ParseError("struct.json 顶层不是 JSON 对象")
    schema_version = _require(obj, "version", "struct.json")
    nodes_obj = _require(obj, "structure", "struct.json")
    if not isinstance(nodes_obj, list):
        raise ParseError("struct.json structure 不是数组")
    nodes = [_parse_node(n) for n in nodes_obj]
    return Structure(schema_version=schema_version, nodes=nodes, raw=obj)


def flatten_chapters(structure: Structure) -> list[StructureNode]:
    """
    深度优先扁平化所有 leaf 节点，按文档顺序。

    返回 StructureNode 列表；调用方负责映射到 Chapter（含 path）。
    """
    result: list[StructureNode] = []

    def walk(nodes: list[StructureNode]) -> None:
        for node in nodes:
            if node.is_leaf():
                result.append(node)
            elif node.children:
                walk(node.children)

    walk(structure.nodes)
    return result
