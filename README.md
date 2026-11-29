<p align="center">
  <img src="https://github.com/AAAAyano206/vault/actions/workflows/test.yml/badge.svg" alt="test">
  <img src="https://img.shields.io/github/v/release/AAAAyano206/vault" alt="release">
</p>

# vault

一个只属于本机的密钥管家：口令、2FA、审计日志、文件加密，全部离线。没有账号，没有云，没有「忘记密码」的客服。

- **加密仓库**：scrypt 派生口令 → 包裹随机主密钥 → ChaCha20-Poly1305 加密条目
- **TOTP**：RFC 6238，终端直接看码，也可以导出 otpauth 链接
- **age 风格文件加密**：X25519 + HKDF-SHA256 + ChaCha20-Poly1305，给公钥就能加密
- **审计日志**：只追加 JSONL + SHA-256 哈希链，改了哪条一验便知
- **WebDAV 同步**：把加密后的 vault.json 丢到 Nextcloud / 坚果云，ETag 防覆盖
- **浏览器扩展**：Manifest V3，连本机 `127.0.0.1` 的 bridge，取口令/验证码不经过网络

## 安装

```bash
pipx install git+https://github.com/AAAAyano206/vault
```

## 快速开始

```bash
vault init                     # 建仓库，口令只在你脑子里
vault add github --username ayano --url https://github.com --tags dev
vault add bank --totp JBSWY3DPEHPK3PXP
vault list
vault get github               # 打印口令（会记审计）
vault get github --copy        # 复制到剪贴板
vault totp bank                # 看验证码
vault get github --field username
```

### 文件加密（age 风格）

```bash
vault keygen laptop
vault keys                     # 看公钥指纹
vault encrypt note.txt --to laptop        # 生成 note.txt.vault
vault decrypt note.txt.vault --key laptop -o note.copy.txt
```

公钥可以直接发给别人，对方用任一实现了同样格式的工具都能加密给你；私钥只在 vault 里，解锁仓库才拿得到。

### 同步到 WebDAV

```bash
# 推（第一次会自动记住 ETag）
vault sync push --remote https://dav.example.com/remote.php/dav/files/me/vault/ \
  --user me --password '应用密码'

# 换台机器拉
vault sync pull --remote https://dav.example.com/remote.php/dav/files/me/vault/ \
  --user me --password '应用密码'
```

远端只看到加密后的文件；`--force` 才会覆盖冲突，否则会拒绝并让你先 pull。

### 浏览器扩展

```bash
vault serve          # 起本地 bridge，打印端口和 token
```

`chrome://extensions` → 开发者模式 → 加载已解压的扩展 → 选 `extension/` 目录 → 选项里填端口和 token。

## 命令

| 命令 | 作用 |
| --- | --- |
| `vault init` | 建仓库 |
| `vault add <名字>` | 加条目（`--password` 省略就生成一个） |
| `vault list [关键词]` | 列条目 |
| `vault get <名字> [--field] [--copy]` | 取口令 / 用户名 / URL / TOTP |
| `vault edit <名字>` | 改字段 |
| `vault rm <名字>` | 删条目（默认要确认） |
| `vault totp <名字> [--watch] [--url]` | 验证码 |
| `vault keygen <名字>` / `vault keys` | 文件加密密钥对 |
| `vault encrypt <文件> --to <密钥>` | 加密文件 |
| `vault decrypt <文件.vault> --key <密钥>` | 解密文件 |
| `vault audit [-n N]` | 审计日志 + 链校验 |
| `vault verify` | 自检条目、TOTP、审计链 |
| `vault passwd` | 换口令（重包主密钥） |
| `vault sync push\|pull --remote <URL>` | WebDAV 同步 |
| `vault serve` | 给扩展用的本地 bridge |

## 安全说明（请认真看）

- 仓库文件在 `~/.vault/vault.json`，用 `VAULT_HOME` 可以换位置。
- 口令用 scrypt（n=2^15, r=8, p=1）派生；主密钥随机生成，只用派生密钥包裹。换口令不需要重新加密条目。
- 加解密用 `cryptography` 的 ChaCha20-Poly1305（AEAD），不自己写密码学。
- 文件加密格式：`VAULT1\n` + JSON 头（收件人公钥、临时公钥、盐）+ base64(nonce‖密文)；HKDF 的 info 固定为 `vaultkeeper-file-v1`，头和密文一起作为 AAD。**目前只支持单收件人**。
- 审计日志不记录口令本身，只记录动作与目标；哈希链只能发现篡改，不能防删除最后几行。
- bridge 监听 `127.0.0.1`，用 token 鉴权；扩展能读到的，本机同用户进程也能读到——这不是沙箱。
- 这是个人工具，不是经过审计的密码管理器；真要托付身家性命，请用 Bitwarden / 1Password / KeePassXC。

## 开发

```bash
git clone https://github.com/AAAAyano206/vault
cd vault
uv venv --python 3.9 && uv pip install -e ".[dev]"
pytest -q
```

模块：`crypto`（KDF/AEAD/文件加密）、`store`（加密仓库）、`totp`、`audit`、`webdav`、`bridge`、`cli`；`extension/` 是浏览器扩展。

## 发版

改 `vaultkeeper/__init__.py` 与 `pyproject.toml` 的版本号，写 `CHANGELOG.md`，然后：

```bash
git tag -a v0.2.0 -m "vaultkeeper v0.2.0"
git push origin v0.2.0
```

## License

MIT
