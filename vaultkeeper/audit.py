"""审计日志：只追加的 JSONL，带哈希链，改一行就对不上。"""

from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Dict, List, Optional

AUDIT_FILE = "audit.jsonl"


def audit_path(home: str) -> str:
    return os.path.join(home, AUDIT_FILE)


def _digest(prev: str, record: Dict[str, object]) -> str:
    raw = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(prev.encode("utf-8") + b"|" + raw).hexdigest()


def read_all(home: str) -> List[Dict[str, object]]:
    path = audit_path(home)
    if not os.path.exists(path):
        return []
    records = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def log(home: str, action: str, target: str = "", ok: bool = True, source: str = "cli") -> Dict[str, object]:
    records = read_all(home)
    prev = str(records[-1].get("hash")) if records else ""
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "action": action,
        "target": target,
        "ok": bool(ok),
        "source": source,
        "prev": prev,
    }
    record["hash"] = _digest(prev, {k: record[k] for k in ("ts", "action", "target", "ok", "source", "prev")})
    os.makedirs(home, exist_ok=True)
    with open(audit_path(home), "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    return record


def verify(home: str) -> Optional[int]:
    """返回第一条坏记录的序号（从 1 开始）；全好返回 None。"""
    prev = ""
    for index, record in enumerate(read_all(home), start=1):
        expected = _digest(prev, {k: record.get(k) for k in ("ts", "action", "target", "ok", "source", "prev")})
        if record.get("hash") != expected or record.get("prev") != prev:
            return index
        prev = str(record.get("hash"))
    return None
