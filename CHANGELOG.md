# Changelog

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
