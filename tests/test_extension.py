import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXT = ROOT / "extension"


def test_manifest_is_valid_mv3():
    data = json.loads((EXT / "manifest.json").read_text(encoding="utf-8"))
    assert data["manifest_version"] == 3
    assert data["action"]["default_popup"] == "popup.html"
    assert (EXT / "popup.html").exists()
    assert (EXT / data["options_page"]).exists()
    assert any("127.0.0.1" in item for item in data["host_permissions"])
    assert "storage" in data["permissions"]


def test_popup_uses_bridge_contract():
    popup = (EXT / "popup.js").read_text(encoding="utf-8")
    assert "X-Vault-Token" in popup
    assert "http://127.0.0.1:" in popup
    assert "/api/" in popup
    assert "entry/${encodeURIComponent(item.name)}/password" in popup
    assert "entry/${encodeURIComponent(item.name)}/totp" in popup


def test_extension_default_port_matches_bridge():
    popup = (EXT / "popup.js").read_text(encoding="utf-8")
    options = (EXT / "options.js").read_text(encoding="utf-8")
    cli = (ROOT / "vaultkeeper" / "cli.py").read_text(encoding="utf-8")
    bridge_port = re.search(r'"--port", type=int, default=(\d+)', cli)
    ext_port = re.search(r"port: (\d+)", popup)
    assert bridge_port and ext_port
    assert bridge_port.group(1) == ext_port.group(1)
    assert ext_port.group(1) in options


def test_masked_entries_have_fields_popup_reads():
    from vaultkeeper import bridge

    masked = bridge._mask(
        {"name": "x", "username": "u", "url": "https://e", "tags": ["a"], "password": "p", "totp": ""}
    )
    assert set(masked) == {"name", "username", "url", "tags", "has_totp", "updated"}
    assert "password" not in masked and "totp" not in masked
