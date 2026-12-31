from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError
from conftest import make_bucket

from csca.checks import s3 as s3checks

ALL_ON = dict.fromkeys(s3checks.PAB_KEYS, True)


def statuses(findings, bucket):
    return {f.control_id: f.status for f in findings if f.resource == bucket}


def test_secure_bucket_passes_everything(session):
    make_bucket(session.client("s3"), "secure", secure=True)
    assert set(statuses(s3checks.run(session), "secure").values()) == {"PASS"}


def test_bare_bucket_fails_where_expected(session):
    make_bucket(session.client("s3"), "bare")
    assert statuses(s3checks.run(session), "bare") == {
        "S3.PUBLIC_ACCESS_BLOCK": "FAIL",
        "S3.PUBLIC_ACL": "PASS",
        # moto does not emulate AWS's SSE-S3 default; a real account reports PASS with AES256 here
        "S3.ENCRYPTION": "FAIL",
        "S3.TLS_ONLY": "FAIL",
        "S3.VERSIONING": "FAIL",
    }


def test_public_acl_is_reported(session):
    client = session.client("s3")
    make_bucket(client, "open")
    rules = {"Rules": [{"ObjectOwnership": "ObjectWriter"}]}
    client.put_bucket_ownership_controls(Bucket="open", OwnershipControls=rules)
    client.put_bucket_acl(Bucket="open", ACL="public-read")
    finding = s3checks.check_public_acl(client, "open")
    assert finding.status == "FAIL"
    assert "READ" in finding.evidence["public_permissions"]


def test_account_level_block_covers_bucket(session):
    client = session.client("s3")
    make_bucket(client, "bare")
    assert s3checks.check_public_access_block(client, "bare", ALL_ON).status == "PASS"


def test_account_block_read_through_s3control(session):
    account = session.client("sts").get_caller_identity()["Account"]
    session.client("s3control").put_public_access_block(AccountId=account, PublicAccessBlockConfiguration=ALL_ON)
    assert s3checks.account_block(session.client("s3control"), account) == ALL_ON
    assert s3checks.account_block(session.client("s3control"), None) == {}


def test_partial_block_names_missing_settings(session):
    client = session.client("s3")
    make_bucket(client, "partial")
    partial = {**ALL_ON, "IgnorePublicAcls": False}
    client.put_public_access_block(Bucket="partial", PublicAccessBlockConfiguration=partial)
    finding = s3checks.check_public_access_block(client, "partial", {})
    assert finding.status == "FAIL" and "IgnorePublicAcls" in finding.message


ARN = "arn:aws:s3:::demo"
DENY = {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [ARN, ARN + "/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}


@pytest.mark.parametrize("override", [
    {"Action": "s3:GetObject", "Resource": ARN + "/one"}, {"Action": ["s3:GetObject"]},
    {"Resource": ARN}, {"Resource": ARN + "/*"}, {"Resource": "arn:aws:s3:::other"},
    {"Effect": "Allow"}, {"Principal": {"AWS": "some-role"}},
    {"Condition": {**DENY["Condition"], "IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}},
    {"Condition": {"Bool": {"aws:SecureTransport": "false", "aws:PrincipalIsAWSService": "false"}}},
])
def test_partial_tls_denies_cannot_pass(override):
    assert not s3checks.denies_insecure_transport({"Statement": [{**DENY, **override}]}, ARN)


def test_tls_single_and_split_statements():
    assert s3checks.denies_insecure_transport({"Statement": DENY}, ARN)
    split = [{**DENY, "Action": ["s3:*"], "Resource": r} for r in DENY["Resource"]]
    assert s3checks.denies_insecure_transport({"Statement": split}, ARN)


def test_account_lookup_distinguishes_absent_from_unreadable(session):
    client = session.client("s3")
    make_bucket(client, "bare")
    make_bucket(client, "covered", secure=True)
    control = MagicMock()
    for code, expected in [("NoSuchPublicAccessBlockConfiguration", "FAIL"), ("AccessDenied", "ERROR")]:
        control.get_public_access_block.side_effect = ClientError({"Error": {"Code": code}}, "GetPublicAccessBlock")
        account = s3checks.account_block(control, "123456789012")
        assert s3checks.check_public_access_block(client, "bare", account).status == expected
        assert s3checks.check_public_access_block(client, "covered", account).status == "PASS"


def test_missing_encryption_config_fails():
    client = MagicMock()
    client.get_bucket_encryption.side_effect = ClientError(
        {"Error": {"Code": "ServerSideEncryptionConfigurationNotFoundError"}}, "GetBucketEncryption")
    assert s3checks.check_encryption(client, "b").status == "FAIL"


def test_check_that_cannot_run_reports_error_not_pass():
    def boom():
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetBucketVersioning")
    finding = s3checks.guarded("S3.VERSIONING", "b", boom)
    assert finding.status == "ERROR" and "AccessDenied" in finding.message


def test_list_buckets_follows_continuation_tokens():
    client = MagicMock()
    client.list_buckets.side_effect = [
        {"Buckets": [{"Name": "a"}], "ContinuationToken": "t"},
        {"Buckets": [{"Name": "b"}]},
    ]
    assert list(s3checks.buckets(client)) == ["a", "b"]


def test_inventory_never_converts_denied_reads_to_safe_defaults():
    from csca import inventory

    denied = ClientError({"Error": {"Code": "AccessDenied"}}, "Read")
    client = MagicMock()
    client.get_public_access_block.side_effect = denied
    with pytest.raises(ClientError):
        inventory.bucket_entry(client, "demo")
    client.get_paginator.return_value.paginate.return_value = [{"Users": [{"UserName": "demo"}]}]
    client.get_login_profile.side_effect = denied
    with pytest.raises(ClientError):
        inventory.user_entries(client, None)
