"""vault 命令行入口。"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import shutil
import string
import subprocess
import sys
from typing import List, Optional

from . import __version__, audit, bridge, crypto, totp, webdav
from .store import Vault, VaultError, default_home

VAULT_ENV = "VAULT_PASSPHRASE"
ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}:,.?"


class CliError(RuntimeError):
    pass


def human_time(value: Optional[str]) -> str:
    return str(value or "")[:19].replace("T", " ")


def read_passphrase(confirm: bool = False) -> str:
    env = os.environ.get(VAULT_ENV)
    if env:
        return env
    first = getpass.getpass("口令：")
    if confirm:
        second = getpass.getpass("再输一次：")
        if first != second:
            raise CliError("两次口令不一样")
    if not first:
        raise CliError("口令不能为空")
    return first


def open_vault(args: argparse.Namespace) -> Vault:
    vault = Vault(args.home)
    vault.unlock(read_passphrase())
    return vault


def save(vault: Vault, args: argparse.Namespace) -> None:
    passphrase = os.environ.get(VAULT_ENV) or read_passphrase()
    vault.save(passphrase)


def generate_password(length: int = 20) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(max(8, length)))


def copy_to_clipboard(text: str) -> bool:
    for command in (["pbcopy"], ["xclip", "-selection", "clipboard"], ["wl-copy"]):
        if shutil.which(command[0]):
            try:
                subprocess.run(command, input=text.encode("utf-8"), check=True, timeout=5)
                return True
            except Exception:
                continue
    return False


# ---- 命令 ----


def cmd_init(args: argparse.Namespace) -> int:
    passphrase = read_passphrase(confirm=True)
    vault = Vault(args.home).create(passphrase)
    audit.log(vault.home, "init", vault.path)
    print("仓库建好了：%s" % vault.path)
    print("提示：口令只在你脑子里，忘了就打不开（没有后门）。")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    password = args.password or generate_password(args.length)
    totp_secret = args.totp or ""
    if totp_secret:
        totp.normalize_secret(totp_secret)
    tags = [tag.strip() for tag in (args.tags or "").split(",") if tag.strip()]
    entry = vault.add(
        args.name,
        password,
        username=args.username or "",
        url=args.url or "",
        notes=args.notes or "",
        totp_secret=totp_secret,
        tags=tags,
    )
    save(vault, args)
    audit.log(vault.home, "add", args.name)
    print("存好了：%s" % entry["name"])
    if not args.password:
        print("生成的口令：%s" % password)
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    entries = vault.search(args.query) if args.query else vault.entries()
    if not entries:
        print("还没有条目，先跑 `vault add <名字>`")
        return 0
    for entry in entries:
        marks = []
        if entry.get("totp"):
            marks.append("2FA")
        if entry.get("tags"):
            marks.append(",".join(str(tag) for tag in entry["tags"]))
        print(
            "%-24s %-24s %-32s %s"
            % (
                entry.get("name"),
                entry.get("username") or "-",
                entry.get("url") or "-",
                " ".join(marks) or "-",
            )
        )
    print("\n共 %d 条" % len(entries))
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    entry = vault.find(args.name)
    field = args.field
    if field == "totp":
        if not entry.get("totp"):
            raise CliError("%s 没有 TOTP 密钥" % entry["name"])
        value = totp.code(str(entry["totp"]))
        print("%s（还剩 %d 秒）" % (value, totp.remaining()))
        audit.log(vault.home, "totp", str(entry["name"]))
        return 0
    value = str(entry.get(field) or "")
    if not value:
        raise CliError("%s 没有 %s" % (entry["name"], field))
    if args.copy:
        if copy_to_clipboard(value):
            print("已复制 %s 的 %s（剪贴板记得清）" % (entry["name"], field))
        else:
            print(value)
    else:
        print(value)
    audit.log(vault.home, "get-" + field, str(entry["name"]))
    return 0


def cmd_edit(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    fields = {}
    for key in ("username", "password", "url", "notes", "totp"):
        value = getattr(args, key)
        if value is not None:
            fields["totp" if key == "totp" else key] = value
    if args.tags is not None:
        fields["tags"] = [tag.strip() for tag in args.tags.split(",") if tag.strip()]
    if not fields:
        raise CliError("没说要改什么（--password / --username / --url / --notes / --tags / --totp）")
    entry = vault.update(args.name, **fields)
    save(vault, args)
    audit.log(vault.home, "edit", str(entry["name"]))
    print("改好了：%s" % entry["name"])
    return 0


def cmd_rm(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    entry = vault.find(args.name)
    if not args.yes:
        answer = input("真的删掉 %s？[y/N] " % entry["name"]).strip().lower()
        if answer != "y":
            print("好的，没删。")
            return 0
    vault.remove(str(entry["name"]))
    save(vault, args)
    audit.log(vault.home, "rm", str(entry["name"]))
    print("删掉了：%s" % entry["name"])
    return 0


def cmd_totp(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    entry = vault.find(args.name)
    if not entry.get("totp"):
        raise CliError("%s 没有 TOTP 密钥" % entry["name"])
    audit.log(vault.home, "totp", str(entry["name"]))
    if args.watch:
        import time

        try:
            while True:
                print("\r%s  还剩 %2d 秒" % (totp.code(str(entry["totp"])), totp.remaining()), end="")
                sys.stdout.flush()
                time.sleep(1)
        except KeyboardInterrupt:
            print()
            return 0
    print("%s（还剩 %d 秒）" % (totp.code(str(entry["totp"])), totp.remaining()))
    if args.url:
        print(totp.otpauth_url(str(entry["totp"]), str(entry["name"])))
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    item = vault.add_key(args.name)
    save(vault, args)
    audit.log(vault.home, "keygen", args.name)
    print("密钥对：%s" % item["name"])
    print("  公钥指纹：%s" % crypto.fingerprint(crypto.unb64(str(item["public"]))))
    print("  （公钥可以直接给别人，让他们加密文件给你）")
    return 0


def cmd_keys(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    if not vault.keys():
        print("还没有密钥，先跑 `vault keygen <名字>`")
        return 0
    for item in vault.keys():
        print(
            "%-16s %s  %s"
            % (
                item.get("name"),
                crypto.fingerprint(crypto.unb64(str(item.get("public")))),
                human_time(str(item.get("created"))),
            )
        )
    return 0


def cmd_encrypt(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    item = vault.key(args.to)
    with open(args.file, "rb") as handle:
        data = handle.read()
    blob = crypto.encrypt_file(crypto.unb64(str(item["public"])), data)
    output = args.output or (args.file + ".vault")
    with open(output, "wb") as handle:
        handle.write(blob)
    audit.log(vault.home, "encrypt", args.file)
    print("加密好了：%s（给 %s）" % (output, item["name"]))
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    item = vault.key(args.key)
    with open(args.file, "rb") as handle:
        blob = handle.read()
    data = crypto.decrypt_file(crypto.unb64(str(item["private"])), blob)
    output = args.output or (args.file[:-6] if args.file.endswith(".vault") else args.file + ".out")
    with open(output, "wb") as handle:
        handle.write(data)
    audit.log(vault.home, "decrypt", args.file)
    print("解密好了：%s" % output)
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    vault = Vault(args.home)
    records = audit.read_all(vault.home)
    if not records:
        print("还没有审计记录")
        return 0
    for record in records[-args.limit :]:
        print(
            "%s  %-12s %-20s %s"
            % (
                human_time(str(record.get("ts"))),
                record.get("action"),
                record.get("target") or "-",
                "ok" if record.get("ok", True) else "FAIL",
            )
        )
    bad = audit.verify(vault.home)
    print("\n共 %d 条；哈希链%s" % (len(records), "完好" if bad is None else "在第 %d 条断了" % bad))
    return 0 if bad is None else 1


def cmd_verify(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    issues: List[str] = []
    names = [str(entry.get("name")) for entry in vault.entries()]
    if len(names) != len(set(names)):
        issues.append("有重名条目")
    for entry in vault.entries():
        if entry.get("totp"):
            try:
                totp.normalize_secret(str(entry["totp"]))
            except totp.TotpError:
                issues.append("TOTP 密钥不合法：%s" % entry.get("name"))
        if not entry.get("password"):
            issues.append("空口令：%s" % entry.get("name"))
    bad = audit.verify(vault.home)
    if bad is not None:
        issues.append("审计日志在第 %d 条断了" % bad)
    if issues:
        for issue in issues:
            print("  ✗ %s" % issue)
        return 1
    print("检查通过：%d 个条目，%d 把密钥，审计链完好" % (len(names), len(vault.keys())))
    return 0


def cmd_passwd(args: argparse.Namespace) -> int:
    vault = Vault(args.home)
    old = os.environ.get(VAULT_ENV) or getpass.getpass("当前口令：")
    vault.unlock(old)
    new = read_passphrase(confirm=True)
    vault.save(new)
    audit.log(vault.home, "passwd", vault.path)
    print("口令换好了。")
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    vault = Vault(args.home)
    url = webdav.join_url(args.remote)
    state_path = os.path.join(vault.home, "sync.json")
    state = {}
    if os.path.exists(state_path):
        state = json.loads(open(state_path, "r", encoding="utf-8").read() or "{}")
    if args.action == "push":
        if not os.path.exists(vault.path):
            raise CliError("本地还没有仓库，先 `vault init`")
        current = webdav.etag(url, args.user or "", args.password or "")
        last = state.get("etag")
        if current and last and current != last and not args.force:
            raise CliError("远端变了，先 `vault sync pull`，或者加 --force 覆盖")
        etag = webdav.push(vault.path, url, args.user or "", args.password or "", if_match=current if last else None)
        state.update({"etag": etag, "remote": url})
        open(state_path, "w", encoding="utf-8").write(json.dumps(state))
        audit.log(vault.home, "sync-push", url)
        print("推上去了：%s" % url)
        return 0
    if not args.force and os.path.exists(vault.path):
        raise CliError("本地已有仓库；确实要用远端覆盖，加 --force")
    etag = webdav.pull(vault.path, url, args.user or "", args.password or "")
    state.update({"etag": etag, "remote": url})
    open(state_path, "w", encoding="utf-8").write(json.dumps(state))
    audit.log(vault.home, "sync-pull", url)
    print("拉下来了：%s" % vault.path)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    vault = open_vault(args)
    audit.log(vault.home, "bridge-start", "127.0.0.1:%d" % args.port)
    return bridge.serve(vault, args.host, args.port)


# ---- 解析 ----


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--home", default=default_home(), help="仓库目录（默认 ~/.vault）")

    parser = argparse.ArgumentParser(prog="vault", description="本地密钥管家")
    parser.add_argument("--version", action="version", version="vault %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("init", parents=[common], help="建仓库")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("add", parents=[common], help="加一条")
    p.add_argument("name")
    p.add_argument("--username", default="")
    p.add_argument("--password", default="")
    p.add_argument("--url", default="")
    p.add_argument("--notes", default="")
    p.add_argument("--totp", default="")
    p.add_argument("--tags", default="")
    p.add_argument("--length", type=int, default=20)
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("list", parents=[common], help="列出条目")
    p.add_argument("query", nargs="?", default="")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("get", parents=[common], help="取一条")
    p.add_argument("name")
    p.add_argument("--field", default="password", choices=["password", "username", "url", "totp"])
    p.add_argument("--copy", action="store_true")
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("edit", parents=[common], help="改一条")
    p.add_argument("name")
    for flag in ("username", "password", "url", "notes", "totp", "tags"):
        p.add_argument("--" + flag, default=None)
    p.set_defaults(func=cmd_edit)

    p = sub.add_parser("rm", parents=[common], help="删一条")
    p.add_argument("name")
    p.add_argument("-y", "--yes", action="store_true")
    p.set_defaults(func=cmd_rm)

    p = sub.add_parser("totp", parents=[common], help="算 TOTP 验证码")
    p.add_argument("name")
    p.add_argument("--watch", action="store_true")
    p.add_argument("--url", action="store_true")
    p.set_defaults(func=cmd_totp)

    p = sub.add_parser("keygen", parents=[common], help="生成一把文件加密密钥")
    p.add_argument("name")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("keys", parents=[common], help="列出密钥")
    p.set_defaults(func=cmd_keys)

    p = sub.add_parser("encrypt", parents=[common], help="加密文件给某把密钥")
    p.add_argument("file")
    p.add_argument("--to", required=True)
    p.add_argument("-o", "--output", default="")
    p.set_defaults(func=cmd_encrypt)

    p = sub.add_parser("decrypt", parents=[common], help="解密文件")
    p.add_argument("file")
    p.add_argument("--key", required=True)
    p.add_argument("-o", "--output", default="")
    p.set_defaults(func=cmd_decrypt)

    p = sub.add_parser("audit", parents=[common], help="看审计日志")
    p.add_argument("-n", "--limit", type=int, default=20)
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("verify", parents=[common], help="自检仓库")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("passwd", parents=[common], help="换口令")
    p.set_defaults(func=cmd_passwd)

    p = sub.add_parser("sync", parents=[common], help="和 WebDAV 同步")
    p.add_argument("action", choices=["push", "pull"])
    p.add_argument("--remote", required=True)
    p.add_argument("--user", default="")
    p.add_argument("--password", default="")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_sync)

    p = sub.add_parser("serve", parents=[common], help="给浏览器扩展起本地桥")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.set_defaults(func=cmd_serve)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        return int(args.func(args))
    except (CliError, VaultError, crypto.CryptoError, totp.TotpError, webdav.DavError) as exc:
        print("出错：%s" % exc, file=sys.stderr)
        return 2
