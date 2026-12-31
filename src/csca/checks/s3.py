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


def account_block(s3control, account_id: str | None) -> dict[str, bool] | None:
    if not (s3control and account_id):
        return {}
    try:
        return s3control.get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        return {} if error_code(exc) == "NoSuchPublicAccessBlockConfiguration" else None


def check_public_access_block(s3, bucket: str, account: dict[str, bool] | None) -> Finding:
    try:
        config = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
            raise
        config = {}
    effective = {k: bool(config.get(k) or (account or {}).get(k)) for k in PAB_KEYS}
    missing = [k for k, on in effective.items() if not on]
    if missing and account is None:
        return Finding("S3.PUBLIC_ACCESS_BLOCK", bucket, ERROR,
                       "Account block unreadable and bucket settings alone are insufficient",
                       {"bucket": config, "account": None})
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


def denies_insecure_transport(policy: dict, bucket_arn: str) -> bool:
    """Recognise explicit blanket denies, including separate bucket and object statements."""
    required = {bucket_arn, f"{bucket_arn}/*"}
    statements = policy.get("Statement", [])
    for stmt in statements if isinstance(statements, list) else [statements]:
        if stmt.get("Effect") != "Deny" or stmt.get("Principal") not in ("*", {"AWS": "*"}):
            continue
        condition = stmt.get("Condition")
        if condition not in ({"Bool": {"aws:SecureTransport": "false"}}, {"Bool": {"aws:SecureTransport": False}}):
            continue
        actions = stmt.get("Action", [])
        if not any(a.lower() in ("*", "s3:*") for a in (actions if isinstance(actions, list) else [actions])):
            continue
        resources = stmt.get("Resource", [])
        resources = resources if isinstance(resources, list) else [resources]
        if "*" in resources:
            return True
        required.difference_update(resources)
    return not required


def check_tls_only(s3, bucket: str) -> Finding:
    try:
        policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as exc:
        if error_code(exc) != "NoSuchBucketPolicy":
            raise
        policy = {}
    ok = denies_insecure_transport(policy, f"arn:{s3.meta.partition}:s3:::{bucket}")
    return Finding("S3.TLS_ONLY", bucket, PASS if ok else FAIL,
                   "Policy denies non-TLS requests" if ok else "No blanket non-TLS deny found for bucket and objects")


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
