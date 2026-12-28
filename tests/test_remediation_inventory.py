from datetime import UTC, datetime, timedelta

from conftest import make_bucket

from csca import inventory, remediation

LATER = datetime.now(UTC) + timedelta(days=200)


def setup_keys(client):
    keys = {}
    for user in ("svc-a", "svc-b"):
        client.create_user(UserName=user)
        keys[user] = client.create_access_key(UserName=user)["AccessKey"]["AccessKeyId"]
    return keys


def key_status(client, user):
    return client.list_access_keys(UserName=user)["AccessKeyMetadata"][0]["Status"]


def test_dry_run_changes_nothing(session):
    client = session.client("iam")
    setup_keys(client)
    log = remediation.deactivate_expired_keys(client, {"svc-a"}, enforce=False, now=LATER)
    assert {e["action"] for e in log} == {"would_deactivate", "skipped_not_allow_listed"}
    assert key_status(client, "svc-a") == "Active"


def test_enforce_only_touches_allow_listed_users(session):
    client = session.client("iam")
    keys = setup_keys(client)
    log = remediation.deactivate_expired_keys(client, {"svc-a"}, enforce=True, now=LATER)
    assert key_status(client, "svc-a") == "Inactive"
    assert key_status(client, "svc-b") == "Active"
    assert all(keys["svc-a"] not in e["resource"] for e in log)


def test_young_keys_are_not_candidates(session):
    client = session.client("iam")
    setup_keys(client)
    assert remediation.deactivate_expired_keys(client, {"svc-a", "svc-b"}, enforce=True) == []


def test_inventory_matches_policy_engine_schema(session):
    s3 = session.client("s3")
    make_bucket(s3, "secure", secure=True)
    make_bucket(s3, "bare")
    ec2 = session.client("ec2")
    ami = ec2.describe_images()["Images"][0]["ImageId"]
    instance = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
    ec2.modify_instance_metadata_options(InstanceId=instance, HttpTokens="required")
    iam = session.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Example-Passw0rd!")
    iam.create_access_key(UserName="alice")

    doc = inventory.collect(session, now=LATER)
    buckets = {b["name"]: b for b in doc["buckets"]}
    assert buckets["bare"]["public_access_block"] is None
    assert all(buckets["secure"]["public_access_block"].values())
    assert doc["instances"][0]["http_tokens"] == "required"
    alice = doc["iam_users"][0]
    assert alice["console_access"] is True and alice["mfa_enabled"] is False
    assert alice["access_keys"][0]["age_days"] >= 199 and len(alice["access_keys"][0]["key_suffix"]) == 4
