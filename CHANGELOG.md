# Changelog

## v0.1.1 — 2026-11-29

扩展契约对齐。

- 新增 `tests/test_extension.py`：校验 MV3 manifest、popup 与 bridge 的接口/请求头一致、扩展默认端口与 `vault serve` 一致、`_mask` 不泄露口令
- 39 个测试（原 35）
- 用真实 bridge 跑通扩展会用到的请求：CORS 预检、`/api/entries`、取口令、取 TOTP、无 token 401

## v0.1.0 — 2026-11-29

第一个版本。

- scrypt 口令派生 + ChaCha20-Poly1305 加密的本地仓库
- 条目管理：add / list / get / edit / rm / search，支持标签和备注
- TOTP（RFC 6238）：终端看码、`--watch` 刷新、otpauth 链接
- X25519 + HKDF + ChaCha20-Poly1305 的 age 风格文件加密
- 只追加的审计日志，SHA-256 哈希链，`audit` 自动发现被改过的记录
- WebDAV 同步（push / pull），用 ETag 防覆盖
- 本地 bridge（127.0.0.1 + token）+ Manifest V3 浏览器扩展
- 35 个测试覆盖加密、TOTP 向量、仓库、审计链、bridge、WebDAV 与 CLI
