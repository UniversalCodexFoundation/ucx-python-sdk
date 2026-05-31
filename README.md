<!-- SPDX-License-Identifier: MIT -->

[English](README_en.md) | 中文

# unicodex (Python SDK)

Unicodex `.ucx` 小说容器的**只读阅读器 SDK**（Python 实现）。

实现 [SDK-API.md](../SDK-API.md) 统一 API 契约的四大能力：

- **parse** — 打开归档、解析 `codex.json` / `struct.json` / `MANIFEST.MF`，列章节、读章节。
- **integrity** — BLAKE3 完整性校验（对每个 manifest 条目，Base64 比对）。
- **verify** — Ed25519 **双层签名**验证（Layer 1 JAR 风格 SF/EC + Layer 2 APK-v2 风格签名块）。
- **decrypt** — UCXE 解密：直接密钥（AES-GCM / ChaCha20-Poly1305）与口令模式（Argon2id / PBKDF2）。

本 SDK **不实现写入 / 签名 / 加密**，仅做阅读器侧的读取与验证。

字节级行为以 [UCX-FORMAT.md](../UCX-FORMAT.md) 为唯一权威依据。

---

## 安装

```bash
pip install unicodex
```

或从源码（src 布局）以可编辑方式安装：

```bash
cd sdk/python
pip install -e .
```

运行时依赖：

| 依赖 | 用途 |
|------|------|
| [`blake3`](https://pypi.org/project/blake3/) | BLAKE3 完整性与签名摘要 |
| [`cryptography`](https://pypi.org/project/cryptography/) | AES-GCM / ChaCha20-Poly1305 / AES-CBC / Ed25519 / X.509 |
| [`argon2-cffi`](https://pypi.org/project/argon2-cffi/) | Argon2id 口令 KDF（低层 `hash_secret_raw`） |

PBKDF2、ZIP、JSON 使用标准库（`hashlib` / `zipfile` / `json`），无第三方依赖。

---

## 用法

### 打开与解析

```python
import unicodex

archive = unicodex.open("sample.ucx")          # 或 unicodex.open_bytes(data)

print(archive.codex.title.main)                # "Sample Novel"
print(archive.codex.ucx_id)                    # "urn:ucx:fe944340-..."
print(archive.codex.creators[0].name)          # "UCX Team"
print(archive.codex.language)                  # "en"

for ch in archive.chapters():                  # 深度优先扁平化叶子
    print(ch.title, ch.file, ch.path)          # "第一章 chapter-001.md content/chapter-001.md"

print(archive.list_files())                    # 归档内全部条目名
```

### 读章节

```python
text = archive.read_chapter_text("chapter-001.md")     # str
raw  = archive.read_chapter("chapter-001.md")          # bytes（可能是 UCXE 密文）
enc  = archive.is_chapter_encrypted("chapter-001.md")  # bool
```

### 完整性校验

```python
result = archive.verify_integrity()
print(result.valid)                            # True 当且仅当所有条目通过
for e in result.entries:
    print(e.name, e.valid, e.expected, e.actual)   # digest 为 Base64（非 hex）
```

### 签名验证

```python
archive = unicodex.open("sample-signed.ucx")
sig = archive.verify_signatures()

print(sig.status)            # "VERIFIED" / "UNSIGNED" / "VALID_WITH_WARNINGS" / "INVALID"
print(sig.layer1_valid, sig.layer2_valid)
signer = sig.signers[0]
print(signer.signer_id)      # "AUTHOR"
print(signer.subject_cn)     # "UCX Sample Signer"
print(signer.fingerprint)    # lowercase-hex BLAKE3(cert_der)，64 hex
print(signer.cert_type)      # "self-signed"
```

> 状态判定严格遵循 UCX-FORMAT §6 状态表：两层都在时任一失败即 `INVALID`；
> 仅一层在且有效 → `VALID_WITH_WARNINGS`；都不在 → `UNSIGNED`。

### 解密（模块级函数，作用于 UCXE 字节）

```python
import base64, unicodex

ucxe = open("plain-aesgcm.ucxe", "rb").read()

# 直接密钥（KDF=None），key 为 32 字节
key = base64.b64decode("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
plaintext = unicodex.decrypt_with_key(ucxe, key)

# 口令模式（Argon2id / PBKDF2），自动 NFC 归一化
plaintext = unicodex.decrypt_with_passphrase(
    open("plain-pass.ucxe", "rb").read(), "sdktest-passphrase"
)

# 探测是否为 UCXE
unicodex.is_ucxe(ucxe)   # True
```

便捷方法（作用于归档章节）：

```python
pt = archive.read_chapter_decrypted_with_key("chapter-001.md", key)
pt = archive.read_chapter_decrypted_with_passphrase("chapter-001.md", "passphrase")
```

> **解密失败折叠为不透明错误**：任何解密失败（认证标签不符、padding 错误、
> KDF 越界、头部被篡改等）均抛 `unicodex.DecryptionError`，文案固定、不泄露根因
> （防 oracle，对齐参考实现）。

---

## 能力矩阵（`capabilities()`）

本 SDK 达 **L3（解析 + 验签 + 解密）**。

```python
caps = unicodex.capabilities()
```

| 能力 | 字段 | 本 SDK |
|------|------|--------|
| 解析 / 列表 / 读章节 | `parse` | ✅ True |
| BLAKE3 完整性 | `integrity` | ✅ True |
| Ed25519 双层验签 | `verify_signatures` | ✅ True |
| 直接密钥解密 | `decrypt_direct_key` | ✅ True |
| 口令解密 | `decrypt_passphrase` | ✅ True |
| 对称算法 | `algorithms` | `AES-256-GCM`, `AES-256-CBC`, `ChaCha20-Poly1305` |
| KDF | `kdfs` | `argon2id`, `pbkdf2` |

支持的全部格式细节：

- **算法**：AES-256-GCM、ChaCha20-Poly1305（AEAD）、AES-256-CBC + HMAC-SHA256（Encrypt-then-MAC）。
- **KDF**：Argon2id（v19，默认 m=65536 KiB、t=3、p=4）、PBKDF2-HMAC-SHA256（默认 600000）。
- **分块模式**：明文 > 64 MiB 的 AEAD 分块（每块独立 nonce/tag，子 nonce = `base[0..8] ‖ u32_be(idx)`）。CBC 永不分块。
- **签名**：Ed25519 + BLAKE3（算法 id `0x0001`），两层都验证；证书有效期与 PEM/EC 交叉校验。

---

## 量化常量

所有 SDK-API §6 常量以 Python `SCREAMING_SNAKE` 命名暴露：

```python
unicodex.MIMETYPE                  # "application/vnd.unicodex+zip"
unicodex.UCXE_MAGIC                # b"UCXE"
unicodex.ALGO_AES_256_GCM          # 0x01
unicodex.KDF_ARGON2ID              # 0x01
unicodex.L2_BLOCK_MAGIC            # b"UCX Sig Block 1\0"
# ... 另见 unicodex.constants 子模块
```

---

## 一致性测试

实现 SDK-API §8 的 T1–T10，断言来自 `testdata/expected.json`：

```bash
cd sdk/python
pip install -e ".[test]"
pytest
```

`testdata/` 为自包含副本（含 `sample.ucx` / `sample-signed.ucx` / `plain-*.ucxe` /
`author.cert.pem` / `plain.txt`），可独立运行。

| 编号 | 覆盖 |
|------|------|
| T1 | `open(sample.ucx).codex` 字段 |
| T2 | `chapters()` 扁平化 |
| T3 | `read_chapter_text` |
| T4 | `verify_integrity`（Base64 digest 比对） |
| T5 | `verify_signatures`(signed) → VERIFIED + signer 元数据 |
| T6 | `verify_signatures`(unsigned) → UNSIGNED |
| T7/T8 | 直接密钥解密 AES-GCM / ChaCha20 |
| T9 | 口令解密（Argon2id） |
| T10 | 篡改密文/头部 → `DecryptionError` |

---

## Limitations（限制 / 已知约束）

- **只读**：不实现写入、签名生成、加密；这是阅读器 SDK 的设计范围。
- **签名块多签名者**：参考夹具与参考实现的 Layer 2 签名块为单签名者布局。
  本 SDK 的 Layer 2 解析按单签名者 blob 实现（与参考实现一致）。Layer 1 支持
  多个签名者（遍历所有 `*.SF`）。
- **证书信任策略**：与参考验证器一致，证书被视为自签名，仅校验有效期窗口与
  内嵌公钥；不做 CA 链 / 路径验证。信任策略留给上层应用。
- **`SignatureStatus.VERIFIED`** 对应契约枚举值 `VERIFIED`（即 UCX-FORMAT
  状态表中的 `Valid`）。
- **Argon2id 依赖 `argon2-cffi`**：若运行环境缺该库，`capabilities().kdfs` 不含
  `argon2id`，且 Argon2id 口令解密会抛 `DecryptionError`（不透明）。PBKDF2 不受影响。
- **大文件分块解密**：已实现并符合规范，但夹具未覆盖（夹具均为小文件）；分块路径
  通过代码审查与格式核验保证正确。

---

## 版本号说明 (Versioning)

本 SDK 采用 `X.Y.Z` 版本号（见项目 ADR-012）：
- **`X.Y`**（前两位）= 所支持的 **UCX 标准版本**（major.minor）。**前两位相同 ⇒ 支持同一 UCX 标准、对外 API 相同**。
- **`Z`**（末位）= 本 SDK 自身的补丁号（修 bug、不改对外 API）。

当前版本 **0.4.0** 对应 UCX 标准 **0.4.x**。当 UCX 标准升级到下一个 minor（如 0.5）时会有新的 SDK 线（0.5.x），
而旧标准线（0.4.x）**持续发布补丁、不被废弃**（类似 Python 对多个版本系列并行维护）。

---

## 许可证

MIT OR Apache-2.0（与父项目一致），见 [LICENSE](./LICENSE)。
