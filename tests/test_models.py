import pytest

from csca.models import ERROR, FAIL, PASS, Finding, controls, decision

ANNEX_A = {f"A.{t}.{n}" for t, last in ((5, 37), (6, 8), (7, 14), (8, 34)) for n in range(1, last + 1)}


def test_unknown_control_is_rejected():
    with pytest.raises(ValueError, match="unknown control"):
        Finding("S3.MADE_UP", "b", PASS, "x")


def test_invalid_status_is_rejected():
    with pytest.raises(ValueError, match="invalid status"):
        Finding("S3.VERSIONING", "b", "MAYBE", "x")


@pytest.mark.parametrize("control_id", sorted(controls()))
def test_catalogue_entry_is_complete(control_id):
    c = controls()[control_id]
    assert c["severity"] in {"HIGH", "MEDIUM", "LOW"}
    assert c["mode"] in {"detect", "suggest", "remediate"}
    assert c["title"] and c["recommendation"]
    assert c["iso27001"] and set(c["iso27001"]) <= ANNEX_A


def test_recommendation_only_on_failures():
    assert Finding("S3.VERSIONING", "b", PASS, "ok").to_dict()["recommendation"] == ""
    assert Finding("S3.VERSIONING", "b", FAIL, "no").to_dict()["recommendation"].startswith("Enable")


@pytest.mark.parametrize(("findings", "expected"), [
    ([], "pass"),
    ([Finding("S3.VERSIONING", "b", FAIL, "")], "pass"),
    ([Finding("S3.ENCRYPTION", "b", FAIL, "")], "warn"),
    ([Finding("S3.VERSIONING", "b", ERROR, "")], "warn"),
    ([Finding("S3.ENCRYPTION", "b", FAIL, ""), Finding("S3.PUBLIC_ACL", "b", FAIL, "")], "fail"),
    ([Finding("S3.PUBLIC_ACL", "b", PASS, "")], "pass"),
])
def test_decision(findings, expected):
    assert decision(findings) == expected
