#!/usr/bin/env python3
"""Regenerates examples/sample-run/ from a synthetic account emulated by moto.

Nothing here touches a real AWS account. The output shows what an audit run
produces; the account, users and buckets are invented.
"""
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

import boto3
from moto import mock_aws

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "examples" / "sample-run"
REGION = "eu-central-1"
FULL = dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)


def build(session):
    s3 = session.client("s3")
    for name in ("example-app-data", "example-public-uploads"):
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": REGION})
        s3.delete_public_access_block(Bucket=name)
    s3.put_public_access_block(Bucket="example-app-data", PublicAccessBlockConfiguration=FULL)
    s3.put_bucket_encryption(Bucket="example-app-data", ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]})
    s3.put_bucket_versioning(Bucket="example-app-data", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_ownership_controls(Bucket="example-public-uploads",
                                     OwnershipControls={"Rules": [{"ObjectOwnership": "ObjectWriter"}]})
    s3.put_bucket_acl(Bucket="example-public-uploads", ACL="public-read")

    iam = session.client("iam")
    iam.create_user(UserName="example-admin")
    iam.create_login_profile(UserName="example-admin", Password="Example-Passw0rd!")
    iam.create_user(UserName="example-ci")
    iam.create_access_key(UserName="example-ci")


def main() -> int:
    os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_DEFAULT_REGION=REGION)
    sys.path.insert(0, str(ROOT / "src"))
    from csca import cli, inventory

    with mock_aws():
        session = boto3.Session(region_name=REGION)
        build(session)
        with patch("csca.cli.boto3.Session", return_value=session):
            code = cli.main(["audit", "--out", str(OUT)])
        (OUT / "inventory.json").write_text(json.dumps(inventory.collect(session), indent=2) + "\n")
    print(f"sample run written to {OUT} (audit exit code {code})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
