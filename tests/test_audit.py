import json

from vaultkeeper import audit


def test_chain_and_verify(tmp_path):
    home = str(tmp_path)
    audit.log(home, "init", "vault")
    audit.log(home, "add", "github")
    audit.log(home, "get-password", "github")
    assert audit.verify(home) is None
    records = audit.read_all(home)
    assert len(records) == 3
    assert records[1]["prev"] == records[0]["hash"]
    assert "hunter2" not in json.dumps(records)


def test_tamper_detected(tmp_path):
    home = str(tmp_path)
    audit.log(home, "init")
    audit.log(home, "add", "github")
    path = audit.audit_path(home)
    lines = open(path, encoding="utf-8").read().splitlines()
    record = json.loads(lines[1])
    record["target"] = "evil"
    lines[1] = json.dumps(record, ensure_ascii=False, sort_keys=True)
    open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    assert audit.verify(home) == 2


def test_empty(tmp_path):
    assert audit.verify(str(tmp_path)) is None
    assert audit.read_all(str(tmp_path)) == []
