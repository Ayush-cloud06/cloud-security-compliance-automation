"""S3 data exposure and protection checks."""
from __future__ import annotations

import json
from collections.abc import Callable, Iterator

from botocore.exceptions import ClientError

from csca.models import ERROR, FAIL, PASS, Finding

PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def buckets(s3) -> Iterator[str]:
    token = None
    while True:
        resp = s3.list_buckets(**({"ContinuationToken": token} if token else {}))
        yield from (b["Name"] for b in resp.get("Buckets", []))
        token = resp.get("ContinuationToken")
        if not token:
            return


def error_code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def account_block(s3control, account_id: str | None) -> dict[str, bool]:
    if not (s3control and account_id):
        return {}
    try:
        return s3control.get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
    except ClientError:
        return {}


def check_public_access_block(s3, bucket: str, account: dict[str, bool]) -> Finding:
    try:
        config = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
            raise
        config = {}
    effective = {k: bool(config.get(k) or account.get(k)) for k in PAB_KEYS}
    missing = [k for k, on in effective.items() if not on]
    return Finding(
        "S3.PUBLIC_ACCESS_BLOCK", bucket, FAIL if missing else PASS,
        f"Public access block settings off: {', '.join(missing)}" if missing else "All four settings enabled",
        {"bucket": config, "account": account},
    )


def check_public_acl(s3, bucket: str) -> Finding:
    grants = s3.get_bucket_acl(Bucket=bucket).get("Grants", [])
    public = sorted({g["Permission"] for g in grants if g.get("Grantee", {}).get("URI") in PUBLIC_GROUPS})
    return Finding(
        "S3.PUBLIC_ACL", bucket, FAIL if public else PASS,
        f"ACL grants {', '.join(public)} to a public group" if public else "No public ACL grants",
        {"public_permissions": public},
    )


def check_encryption(s3, bucket: str) -> Finding:
    try:
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    except ClientError as exc:
        if error_code(exc) != "ServerSideEncryptionConfigurationNotFoundError":
            raise
        return Finding("S3.ENCRYPTION", bucket, FAIL, "No default encryption configured")
    algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
    return Finding("S3.ENCRYPTION", bucket, PASS, f"Default encryption {algo}", {"algorithm": algo})


def denies_insecure_transport(policy: dict) -> bool:
    for stmt in policy.get("Statement", []):
        if stmt.get("Effect") != "Deny":
            continue
        cond = stmt.get("Condition", {}).get("Bool", {})
        if str(cond.get("aws:SecureTransport", "")).lower() == "false" and stmt.get("Principal") in ("*", {"AWS": "*"}):
            return True
    return False


def check_tls_only(s3, bucket: str) -> Finding:
    try:
        policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as exc:
        if error_code(exc) != "NoSuchBucketPolicy":
            raise
        policy = {}
    ok = denies_insecure_transport(policy)
    return Finding("S3.TLS_ONLY", bucket, PASS if ok else FAIL,
                   "Policy denies non-TLS requests" if ok else "No policy statement denies non-TLS requests")


def check_versioning(s3, bucket: str) -> Finding:
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status", "Disabled")
    return Finding("S3.VERSIONING", bucket, PASS if status == "Enabled" else FAIL,
                   f"Versioning is {status}", {"status": status})


def guarded(control_id: str, bucket: str, check: Callable[[], Finding]) -> Finding:
    """A check that cannot run reports ERROR for that bucket instead of stopping the audit."""
    try:
        return check()
    except ClientError as exc:
        return Finding(control_id, bucket, ERROR, f"could not evaluate: {error_code(exc)}")


def run(session, account_id: str | None = None) -> list[Finding]:
    s3 = session.client("s3")
    account = account_block(session.client("s3control"), account_id)
    findings = []
    for bucket in buckets(s3):
        findings += [
            guarded("S3.PUBLIC_ACCESS_BLOCK", bucket, lambda b=bucket: check_public_access_block(s3, b, account)),
            guarded("S3.PUBLIC_ACL", bucket, lambda b=bucket: check_public_acl(s3, b)),
            guarded("S3.ENCRYPTION", bucket, lambda b=bucket: check_encryption(s3, b)),
            guarded("S3.TLS_ONLY", bucket, lambda b=bucket: check_tls_only(s3, b)),
            guarded("S3.VERSIONING", bucket, lambda b=bucket: check_versioning(s3, b)),
        ]
    return findings
