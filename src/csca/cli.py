"""Command line entry point.

    csca audit [--services iam,s3] [--out DIR]
    csca remediate iam-keys --allow-user NAME [--allow-user NAME ...] [--enforce]
    csca inventory --out inventory.json

audit exit codes: 0 pass, 1 fail (a HIGH control failed), 2 warn (MEDIUM failed or
a check could not run), 3 error (no credentials, AWS unreachable).
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from csca import __version__, evidence, inventory, remediation
from csca.checks import iam, s3
from csca.models import decision

EXIT = {"pass": 0, "fail": 1, "warn": 2}
SERVICES = ("iam", "s3")


def account_id(session) -> str | None:
    try:
        return session.client("sts").get_caller_identity()["Account"]
    except (ClientError, BotoCoreError):
        return None


def cmd_audit(args, session) -> int:
    services = [s.strip() for s in args.services.split(",") if s.strip()]
    unknown = set(services) - set(SERVICES)
    if not services:
        print("error: select at least one service", file=sys.stderr)
        return 3
    if unknown:
        print(f"error: unknown service(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 3
    started = datetime.now(UTC).isoformat(timespec="seconds")
    acct = account_id(session)
    if acct is None:
        print("error: no usable AWS credentials (sts:GetCallerIdentity failed)", file=sys.stderr)
        return 3
    findings = []
    if "iam" in services:
        findings += iam.run(session)
    if "s3" in services:
        findings += s3.run(session, acct)
    meta = {
        "account": evidence.mask_account(acct),
        "region": session.region_name,
        "services": services,
        "started_at": started,
        "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    out = Path(args.out)
    evidence.write_run(out, findings, meta)
    print((out / "summary.md").read_text())
    return EXIT[decision(findings)]


def cmd_remediate(args, session) -> int:
    log = remediation.deactivate_expired_keys(session.client("iam"), set(args.allow_user), args.enforce)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "remediation-log.json").write_text(json.dumps(log, indent=2) + "\n")
    for entry in log:
        print(f"{entry['action']:<26} {entry['resource']} ({entry['age_days']} days)")
    if not log:
        print("No active keys older than the limit.")
    return 0


def cmd_inventory(args, session) -> int:
    doc = inventory.collect(session)
    Path(args.out).write_text(json.dumps(doc, indent=2) + "\n")
    print(f"Inventory written to {args.out}: {len(doc['buckets'])} buckets, "
          f"{len(doc['instances'])} instances, {len(doc['iam_users'])} IAM users")
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="csca", description="AWS security audits mapped to ISO/IEC 27001:2022")
    p.add_argument("--version", action="version", version=f"csca {__version__}")
    p.add_argument("--profile", help="AWS named profile")
    p.add_argument("--region", help="AWS region")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="verify a saved audit offline")
    v.add_argument("directory", type=Path)

    a = sub.add_parser("audit", help="evaluate controls and write evidence")
    a.add_argument("--services", default=",".join(SERVICES), help="comma-separated: iam,s3")
    a.add_argument("--out", default="output", help="evidence directory")
    a.set_defaults(func=cmd_audit)

    r = sub.add_parser("remediate", help="allow-listed remediation (dry run unless --enforce)")
    r.add_argument("target", choices=["iam-keys"])
    r.add_argument("--allow-user", action="append", default=[], help="IAM user whose expired keys may be deactivated")
    r.add_argument("--enforce", action="store_true", help="make the change; without it nothing is modified")
    r.add_argument("--out", default="output", help="directory for remediation-log.json")
    r.set_defaults(func=cmd_remediate)

    i = sub.add_parser("inventory", help="runtime inventory for Cloud Policy Engine")
    i.add_argument("--out", default="inventory.json")
    i.set_defaults(func=cmd_inventory)
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "verify":
        try:
            result = evidence.verify_run(args.directory)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            print(f"verification failed: {exc}", file=sys.stderr)
            return 3
        print(f"Evidence verified. Audit decision: {result}")
        return 0
    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        return args.func(args, session)
    except (BotoCoreError, ClientError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
