from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

from botocore.exceptions import ClientError

from csca.checks import iam


def by_control(findings, control_id):
    return [f for f in findings if f.control_id == control_id]


def test_root_checks(session):
    findings = iam.check_root(session.client("iam"))
    assert {f.control_id: f.status for f in findings} == {"IAM.ROOT_MFA": "FAIL", "IAM.ROOT_ACCESS_KEYS": "PASS"}


def test_root_check_reports_error_when_unreadable():
    client = MagicMock()
    client.get_account_summary.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "GetAccountSummary")
    assert {f.status for f in iam.check_root(client)} == {"ERROR"}


def test_console_user_without_mfa_fails_and_api_only_user_is_skipped(session):
    client = session.client("iam")
    client.create_user(UserName="alice")
    client.create_login_profile(UserName="alice", Password="Example-Passw0rd!")
    client.create_user(UserName="ci-bot")
    findings = iam.check_console_mfa(client)
    assert [(f.resource, f.status) for f in findings] == [("alice", "FAIL")]


def test_console_user_with_mfa_passes(session):
    client = session.client("iam")
    client.create_user(UserName="bob")
    client.create_login_profile(UserName="bob", Password="Example-Passw0rd!")
    serial = client.create_virtual_mfa_device(VirtualMFADeviceName="bob")["VirtualMFADevice"]["SerialNumber"]
    client.enable_mfa_device(UserName="bob", SerialNumber=serial, AuthenticationCode1="123456",
                             AuthenticationCode2="654321")
    assert [f.status for f in iam.check_console_mfa(client)] == ["PASS"]


def test_key_age_thresholds_and_masking(session):
    client = session.client("iam")
    client.create_user(UserName="svc")
    key_id = client.create_access_key(UserName="svc")["AccessKey"]["AccessKeyId"]
    now = datetime.now(UTC)

    fresh = iam.check_access_keys(client, now)
    assert {f.status for f in fresh} == {"PASS"}

    aging = iam.check_access_keys(client, now + timedelta(days=100))
    assert by_control(aging, "IAM.KEY_ROTATION")[0].status == "FAIL"
    assert by_control(aging, "IAM.KEY_EXPIRED")[0].status == "PASS"

    old = iam.check_access_keys(client, now + timedelta(days=200))
    assert {f.status for f in old} == {"FAIL"}
    assert old[0].resource == f"svc/****{key_id[-4:]}"
    assert key_id not in str([f.to_dict() for f in old])


def test_inactive_keys_are_ignored(session):
    client = session.client("iam")
    client.create_user(UserName="svc")
    key_id = client.create_access_key(UserName="svc")["AccessKey"]["AccessKeyId"]
    client.update_access_key(UserName="svc", AccessKeyId=key_id, Status="Inactive")
    assert iam.check_access_keys(client, datetime.now(UTC) + timedelta(days=400)) == []


def test_run_covers_all_iam_controls(session):
    client = session.client("iam")
    client.create_user(UserName="u")
    client.create_login_profile(UserName="u", Password="Example-Passw0rd!")
    client.create_access_key(UserName="u")
    ids = {f.control_id for f in iam.run(session)}
    assert ids == {"IAM.ROOT_MFA", "IAM.ROOT_ACCESS_KEYS", "IAM.CONSOLE_MFA", "IAM.KEY_ROTATION", "IAM.KEY_EXPIRED"}
