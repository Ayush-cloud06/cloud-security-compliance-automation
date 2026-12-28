"""Allow-listed, reversible remediation.

Only one remediation exists: deactivating active access keys older than the
IAM.KEY_EXPIRED limit. Deactivation (not deletion) can be undone in one call if a
workload turns out to depend on the key. Nothing happens unless --enforce is given
and the user is on the allow-list; every decision is logged either way.
S3 controls stay suggest-only: blocking access on a bucket in use can break a
production workload, so that change belongs in reviewed Terraform.
"""
from __future__ import annotations

from datetime import UTC, datetime

from csca.checks.iam import EXPIRE_DAYS, mask_key, users


def expired_keys(iam, now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(UTC)
    found = []
    for user in users(iam):
        for key in iam.list_access_keys(UserName=user["UserName"])["AccessKeyMetadata"]:
            age = (now - key["CreateDate"]).days
            if key["Status"] == "Active" and age > EXPIRE_DAYS:
                found.append({"user": user["UserName"], "key_id": key["AccessKeyId"], "age_days": age})
    return found


def deactivate_expired_keys(iam, allow_users: set[str], enforce: bool = False,
                            now: datetime | None = None) -> list[dict]:
    log = []
    for k in expired_keys(iam, now):
        entry = {
            "control_id": "IAM.KEY_EXPIRED",
            "resource": f"{k['user']}/{mask_key(k['key_id'])}",
            "age_days": k["age_days"],
            "mode": "ENFORCE" if enforce else "DRY_RUN",
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        if k["user"] not in allow_users:
            entry["action"] = "skipped_not_allow_listed"
        elif not enforce:
            entry["action"] = "would_deactivate"
        else:
            iam.update_access_key(UserName=k["user"], AccessKeyId=k["key_id"], Status="Inactive")
            entry["action"] = "deactivated"
        log.append(entry)
    return log
