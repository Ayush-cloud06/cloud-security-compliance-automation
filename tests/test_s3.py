from unittest.mock import MagicMock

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


def test_tls_policy_detection():
    cond = {"Bool": {"aws:SecureTransport": "false"}}
    deny = {"Statement": [{"Effect": "Deny", "Principal": "*", "Condition": cond}]}
    allow = {"Statement": [{"Effect": "Allow", "Principal": "*", "Condition": cond}]}
    assert s3checks.denies_insecure_transport(deny)
    assert not s3checks.denies_insecure_transport(allow)
    assert not s3checks.denies_insecure_transport({})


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
