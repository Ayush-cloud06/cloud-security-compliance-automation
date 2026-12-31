"""Writes one audit run as evidence: findings (JSON and CSV), a summary, and a manifest
with the SHA-256 of every file so a reviewer can tell if anything changed afterwards.
The hashes travel with the files, so this shows integrity, not authenticity."""
from __future__ import annotations

import csv
import hashlib
import io
import json
from dataclasses import fields
from pathlib import Path
from typing import Any

from csca import __version__
from csca.models import ERROR, FAIL, SEVERITIES, Finding, decision

FILES = ("findings.json", "findings.csv", "summary.md")
CSV_FIELDS = ["control_id", "severity", "status", "resource", "message", "iso27001", "checked_at"]


def mask_account(account_id: str | None) -> str | None:
    return f"********{account_id[-4:]}" if account_id else None


def counts(findings: list[Finding]) -> dict[str, Any]:
    failed = [f for f in findings if f.status == FAIL]
    return {
        "evaluated": len(findings),
        "failed": {s: sum(f.severity == s for f in failed) for s in SEVERITIES},
        "errors": sum(f.status == ERROR for f in findings),
    }


def summary_markdown(findings: list[Finding], meta: dict[str, Any]) -> str:
    c = counts(findings)
    lines = [
        "# Audit summary",
        "",
        f"- Decision: **{decision(findings)}**",
        f"- Account: {meta.get('account') or 'unknown'}, region {meta.get('region') or 'default'}",
        f"- Services: {', '.join(meta.get('services', []))}",
        f"- Checks evaluated: {c['evaluated']}, could not evaluate: {c['errors']}",
        "- Failed: " + ", ".join(f"{s} {n}" for s, n in c["failed"].items()),
        "",
    ]
    open_items = [f for f in findings if f.status != "PASS"]
    if open_items:
        lines += ["| Severity | Control | Resource | Status | ISO 27001:2022 | Finding |", "|---|---|---|---|---|---|"]
        for f in sorted(open_items, key=lambda f: (SEVERITIES.index(f.severity), f.control_id, f.resource)):
            iso = ", ".join(f.control["iso27001"])
            lines.append(f"| {f.severity} | {f.control_id} | {f.resource} | {f.status} | {iso} | {f.message} |")
    return "\n".join(lines) + "\n"


def findings_csv(records: list[dict]) -> str:
    fh = io.StringIO(newline="")
    writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for r in records:
        writer.writerow({**r, "iso27001": " ".join(r["iso27001"])})
    return fh.getvalue()


def verify_run(out: Path) -> str:
    """Check the fixed audit bundle offline against the installed control catalogue."""
    manifest = json.loads((out / "manifest.json").read_bytes())
    if not isinstance(manifest, dict) or manifest.get("tool") != "csca":
        raise ValueError("invalid audit manifest")
    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != set(FILES):
        raise ValueError("unexpected manifest file list")
    data = {}
    for name in FILES:
        data[name] = (out / name).read_bytes()
        if hashlib.sha256(data[name]).hexdigest() != files[name]:
            raise ValueError(f"checksum mismatch for {name}")
    records = json.loads(data["findings.json"])
    if not isinstance(records, list):
        raise ValueError("expected a list of findings")
    findings = []
    for record in records:
        finding = Finding(**{f.name: record[f.name] for f in fields(Finding)})
        if finding.to_dict() != record:
            raise ValueError("finding does not match installed control catalogue")
        findings.append(finding)
    result = decision(findings)
    if manifest.get("decision") != result or manifest.get("counts") != counts(findings):
        raise ValueError("decision or counts disagree with findings")
    if data["findings.csv"] != findings_csv(records).encode():
        raise ValueError("CSV disagrees with findings")
    if data["summary.md"].decode().splitlines() != summary_markdown(findings, manifest).splitlines():
        raise ValueError("summary disagrees with findings")
    return result


def write_run(out: Path, findings: list[Finding], meta: dict[str, Any]) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    records = [f.to_dict() for f in findings]
    (out / "findings.json").write_text(json.dumps(records, indent=2, default=str) + "\n")
    (out / "findings.csv").write_bytes(findings_csv(records).encode())
    (out / "summary.md").write_text(summary_markdown(findings, meta))
    manifest = {
        "tool": "csca",
        "version": __version__,
        **meta,
        "decision": decision(findings),
        "counts": counts(findings),
        "files": {
            name: hashlib.sha256((out / name).read_bytes()).hexdigest()
            for name in FILES
        },
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, default=str) + "\n")
    return manifest
