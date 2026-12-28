"""IAM identity and credential checks."""
from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime

from botocore.exceptions import ClientError

from csca.models import ERROR, FAIL, PASS, Finding

ROTATE_DAYS = 90
EXPIRE_DAYS = 180


def mask_key(key_id: str) -> str:
    """Keep only the last four characters of an access key ID in any output."""
    return f"****{key_id[-4:]}"


def users(iam) -> Iterator[dict]:
    for page in iam.get_paginator("list_users").paginate():
        yield from page["Users"]


def check_root(iam) -> list[Finding]:
    try:
        summary = iam.get_account_summary()["SummaryMap"]
    except ClientError as exc:
        msg = f"could not read account summary: {exc.response['Error']['Code']}"
        return [Finding("IAM.ROOT_MFA", "root", ERROR, msg), Finding("IAM.ROOT_ACCESS_KEYS", "root", ERROR, msg)]
    mfa = summary.get("AccountMFAEnabled", 0) == 1
    keys = summary.get("AccountAccessKeysPresent", 0)
    return [
        Finding("IAM.ROOT_MFA", "root", PASS if mfa else FAIL,
                "Root MFA is enabled" if mfa else "Root user has no MFA device"),
        Finding("IAM.ROOT_ACCESS_KEYS", "root", FAIL if keys else PASS,
                f"Root user has {keys} access key(s)" if keys else "Root user has no access keys",
                {"access_keys_present": keys}),
    ]


def check_console_mfa(iam) -> list[Finding]:
    findings = []
    for user in users(iam):
        name = user["UserName"]
        try:
            iam.get_login_profile(UserName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                continue  # no console password, control does not apply
            findings.append(Finding("IAM.CONSOLE_MFA", name, ERROR, f"could not read login profile: {exc}"))
            continue
        devices = iam.list_mfa_devices(UserName=name)["MFADevices"]
        findings.append(Finding(
            "IAM.CONSOLE_MFA", name, PASS if devices else FAIL,
            "Console access with MFA" if devices else "Console access without MFA",
            {"mfa_devices": len(devices)},
        ))
    return findings


def check_access_keys(iam, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(UTC)
    findings = []
    for user in users(iam):
        name = user["UserName"]
        for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            if key["Status"] != "Active":
                continue
            age = (now - key["CreateDate"]).days
            resource = f"{name}/{mask_key(key['AccessKeyId'])}"
            evidence = {"age_days": age, "created": key["CreateDate"].isoformat()}
            findings.append(Finding(
                "IAM.KEY_ROTATION", resource, FAIL if age > ROTATE_DAYS else PASS,
                f"Active key is {age} days old (limit {ROTATE_DAYS})", evidence,
            ))
            findings.append(Finding(
                "IAM.KEY_EXPIRED", resource, FAIL if age > EXPIRE_DAYS else PASS,
                f"Active key is {age} days old (limit {EXPIRE_DAYS})", evidence,
            ))
    return findings


def run(session) -> list[Finding]:
    iam = session.client("iam")
    return check_root(iam) + check_console_mfa(iam) + check_access_keys(iam)
