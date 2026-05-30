# SPDX-License-Identifier: MIT OR Apache-2.0
"""
errors.py —— Unicodex SDK 统一错误模型（Error model）。

按 SDK-API.md §5 定义错误类别，并映射到 Python 的异常类层级。所有 SDK 错误
继承自 ``UcxError``，便于调用方 ``except UcxError`` 一网打尽。

关键约束：解密失败必须折叠为单一不透明的 ``DecryptionError``，文案固定、
不泄露具体原因（防 oracle 攻击，对齐参考实现 ucx-crypto/src/lib.rs:138-152）。

The error hierarchy mirrors the unified categories so callers can map them to
the same conceptual errors as any other Unicodex SDK.
"""

from __future__ import annotations


class UcxError(Exception):
    """所有 Unicodex SDK 错误的基类（base class for all SDK errors）。"""


class InvalidFormat(UcxError):
    """
    非法格式：非 ZIP、mimetype 不符、UCX MAJOR>1、UCXE magic/version 非法等。

    对应 SDK-API.md §5 的 ``InvalidFormat`` 类别。
    """


class NotFound(UcxError):
    """请求的归档条目 / 章节不存在（对应 ``NotFound`` 类别）。"""


class ParseError(UcxError):
    """JSON / MANIFEST 解析失败（对应 ``ParseError`` 类别）。"""


class Unsupported(UcxError):
    """
    该 SDK 未实现的算法 / KDF / 能力（对应 ``Unsupported`` 类别）。

    当调用一个本 SDK 声明不支持的能力时抛出，而非静默返回错误数据。
    """


class DecryptionError(UcxError):
    """
    解密失败的不透明错误（对应 ``DecryptionError`` 类别）。

    无论根因是认证标签不符、padding 错误、KDF 参数越界还是头部被篡改，
    一律折叠为本异常并使用固定文案，避免成为攻击者的解密 oracle。

    Any decryption-related failure collapses into this single opaque error with
    a fixed message so that no information about the cause leaks to the caller.
    """

    # 固定文案：永远不变、不携带细节。
    _MESSAGE = "decryption failed"

    def __init__(self) -> None:  # noqa: D401 - 简单构造
        super().__init__(self._MESSAGE)


class IoError(UcxError):
    """文件读写失败（对应 ``IoError`` 类别）。I/O 错误可透传细节。"""
