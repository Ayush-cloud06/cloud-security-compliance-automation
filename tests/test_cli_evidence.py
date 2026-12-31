import csv
import hashlib
import json
from unittest.mock import patch

from conftest import make_bucket

from csca import cli


def run(argv, session):
    with patch("csca.cli.boto3.Session", return_value=session):
        return cli.main(argv)


def test_audit_writes_evidence_and_exit_code(session, tmp_path):
    make_bucket(session.client("s3"), "bare")
    out = tmp_path / "run"
    code = run(["audit", "--out", str(out)], session)
    assert code == 1  # root MFA and the public access block are HIGH failures
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["decision"] == "fail"
    assert manifest["account"].startswith("********")
    for name, digest in manifest["files"].items():
        assert hashlib.sha256((out / name).read_bytes()).hexdigest() == digest
    rows = list(csv.DictReader((out / "findings.csv").open()))
    assert {r["control_id"] for r in rows} >= {"S3.PUBLIC_ACCESS_BLOCK", "IAM.ROOT_MFA"}
    assert "| HIGH |" in (out / "summary.md").read_text()


def test_audit_single_service(session, tmp_path):
    make_bucket(session.client("s3"), "secure", secure=True)
    code = run(["audit", "--services", "s3", "--out", str(tmp_path)], session)
    assert code == 0
    assert json.loads((tmp_path / "manifest.json").read_text())["services"] == ["s3"]


def test_unknown_service_is_an_error(session, tmp_path):
    assert run(["audit", "--services", "rds", "--out", str(tmp_path)], session) == 3


def test_missing_credentials_is_an_error(session, tmp_path):
    with patch("csca.cli.account_id", return_value=None):
        assert run(["audit", "--out", str(tmp_path)], session) == 3


def test_remediate_dry_run_writes_log(session, tmp_path, capsys):
    assert run(["remediate", "iam-keys", "--allow-user", "nobody", "--out", str(tmp_path)], session) == 0
    assert json.loads((tmp_path / "remediation-log.json").read_text()) == []
    assert "No active keys" in capsys.readouterr().out


def test_inventory_command(session, tmp_path):
    out = tmp_path / "inventory.json"
    assert run(["inventory", "--out", str(out)], session) == 0
    assert set(json.loads(out.read_text())) >= {"buckets", "instances", "iam_users"}


def test_empty_service_selection_cannot_pass(session, tmp_path):
    assert run(["audit", "--services", " , ", "--out", str(tmp_path)], session) == 3
    assert not (tmp_path / "manifest.json").exists()


def test_offline_verify_rejects_inconsistent_reports(tmp_path, capsys):
    from csca import evidence
    from csca.models import FAIL, Finding

    with patch("csca.cli.boto3.Session", side_effect=AssertionError("offline only")):
        verify = ["verify", str(tmp_path)]
        assert cli.main(verify) == 3
        manifest = evidence.write_run(tmp_path, [Finding("IAM.ROOT_MFA", "root", FAIL, "missing")], {})
        assert cli.main(verify) == 0
        assert "Audit decision: fail" in capsys.readouterr().out
        path = tmp_path / "manifest.json"
        for change in ({"decision": "pass"}, {"counts": {}}, {"files": {}}):
            path.write_text(json.dumps({**manifest, **change}))
            assert cli.main(verify) == 3
        for name in manifest["files"]:
            path.write_text(json.dumps(manifest))
            file = tmp_path / name
            original = file.read_bytes()
            changed = original.replace(b"missing", b"modified")
            file.write_bytes(changed)
            assert cli.main(verify) == 3
            files = {**manifest["files"], name: hashlib.sha256(changed).hexdigest()}
            path.write_text(json.dumps({**manifest, "files": files}))
            assert cli.main(verify) == 3
            file.write_bytes(original)
