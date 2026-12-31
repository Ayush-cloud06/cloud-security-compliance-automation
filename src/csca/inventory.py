"""Runtime inventory in the input format of Cloud Policy Engine's runtime rules.

    csca inventory --out inventory.json
    python3 scripts/evaluate.py inventory.json   # in Cloud-Policy-Engine
"""
from __future__ import annotations

from datetime import UTC, datetime

from botocore.exceptions import ClientError

from csca.checks.iam import users
from csca.checks.s3 import PUBLIC_GROUPS, buckets


def bucket_entry(s3, name: str) -> dict:
    try:
        block = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise
        block = None
    grants = s3.get_bucket_acl(Bucket=name).get("Grants", [])
    public = any(g.get("Grantee", {}).get("URI") in PUBLIC_GROUPS for g in grants)
    return {"name": name, "public_access_block": block, "acl_public": public}


def instance_entries(ec2) -> list[dict]:
    out = []
    for page in ec2.get_paginator("describe_instances").paginate():
        for reservation in page["Reservations"]:
            for i in reservation["Instances"]:
                out.append({
                    "id": i["InstanceId"],
                    "http_tokens": i.get("MetadataOptions", {}).get("HttpTokens", "optional"),
                    "state": i["State"]["Name"],
                })
    return out


def user_entries(iam, now: datetime) -> list[dict]:
    out = []
    for user in users(iam):
        name = user["UserName"]
        try:
            iam.get_login_profile(UserName=name)
            console = True
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
            console = False
        keys = [{
            "key_suffix": k["AccessKeyId"][-4:],
            "age_days": (now - k["CreateDate"]).days,
            "active": k["Status"] == "Active",
        } for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]]
        out.append({
            "name": name,
            "console_access": console,
            "mfa_enabled": bool(iam.list_mfa_devices(UserName=name)["MFADevices"]),
            "access_keys": keys,
        })
    return out


def collect(session, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    s3 = session.client("s3")
    return {
        "collected_at": now.isoformat(timespec="seconds"),
        "buckets": [bucket_entry(s3, b) for b in buckets(s3)],
        "instances": instance_entries(session.client("ec2")),
        "iam_users": user_entries(session.client("iam"), now),
    }
