# Cloud Security & Compliance Automation

[![CI](https://github.com/Ayush-cloud06/cloud-security-compliance-automation/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Ayush-cloud06/cloud-security-compliance-automation/actions/workflows/ci.yml)

A Python (boto3) tool that audits an AWS account's IAM and S3 configuration with ten technical checks mapped to **eight ISO/IEC 27001:2022 Annex A controls**, writes audit evidence with checksums, and offers one allow-listed, reversible remediation. It is the runtime half of a pair: [Cloud Policy Engine](https://github.com/Ayush-cloud06/Cloud-Policy-Engine) checks Terraform before deployment, and this tool checks what is actually running.

## 1. What it shows

| | |
|---|---|
| Controls | 10 (5 IAM, 5 S3), defined once in [`controls.yaml`](src/csca/controls.yaml) with severity, Annex A references and mode |
| Tests | 59 tests including emulated AWS (moto) and offline evidence verification, coverage at least 90% enforced in CI (96% locally) |
| Evidence | findings as JSON and CSV, a Markdown summary, a manifest covering the three audit files and an offline verifier |
| Remediation | deactivate expired access keys: dry run unless `--enforce`, allow-listed users only, reversible |
| Integration | `csca inventory` writes the input format of Cloud Policy Engine's runtime rules |

A complete run against a synthetic account is in [`examples/sample-run/`](examples/sample-run/).

**Scope: placeholder data by design.** Everything in this repository runs against moto, an AWS emulator, with an invented account, users and buckets. No real AWS account is scanned. The same commands work against any account the caller has credentials for.

## 2. Usage

```bash
pip install .
csca verify examples/sample-run             # offline, exits 0 for intact evidence even if the audit failed
csca audit --out output/                    # all controls; exit 0 pass, 1 fail, 2 warn, 3 error
csca audit --services s3 --out output/s3    # one service
csca remediate iam-keys --allow-user ci-deployer             # dry run: shows what would change
csca remediate iam-keys --allow-user ci-deployer --enforce   # deactivates that user's expired keys
csca inventory --out inventory.json          # feed to Cloud Policy Engine's runtime rules
```

`--profile` and `--region` select the AWS profile and region. The audit only reads; the AWS managed policy `SecurityAudit` is meant to cover these read calls. Remediation additionally needs `iam:UpdateAccessKey`.

## 3. How it works

```mermaid
flowchart LR
    A["csca audit"] --> C["checks/iam.py<br/>checks/s3.py"]
    C --> F["Finding<br/>control, resource, PASS / FAIL / ERROR, evidence"]
    Y[("controls.yaml<br/>severity, ISO 27001, mode")] --> F
    F --> D{"decision"}
    D --> E["evidence/<br/>findings.json, findings.csv,<br/>summary.md, manifest.json"]
    I["csca inventory"] --> J[("inventory.json")] --> P["Cloud Policy Engine<br/>runtime rules"]
    R["csca remediate iam-keys"] --> L[("remediation-log.json")]
```

- **Checks find, the catalogue decides.** A check returns `PASS`, `FAIL` or `ERROR`. Severity and references come from `controls.yaml`, and an unknown control ID raises an error instead of being reported.
- **Fail closed.** A check that cannot run reports `ERROR` for that resource; any `ERROR` makes the decision at least `warn`. No credentials at all is exit 3.
- **Account-level settings count.** A bucket passes the public access block control if the account-level block covers what the bucket lacks.
- **Secrets stay out of output.** Access key IDs are masked to the last four characters; the account ID to its last four digits.

The controls, decision rules, remediation design and evidence files are described in [COMPLIANCE.md](COMPLIANCE.md).

## 4. Capability status

- **Implemented** = runs in CI, and a test shows it doing the real thing.
- **Simulated** = runs against placeholder data on purpose (the moto emulator), and says so.
- **Planned** = designed or written down only.

| Capability | Status | Evidence |
|---|---|---|
| IAM and S3 checks, with pagination and per-resource error handling | ✅ Implemented; 🎭 exercised against moto only | `src/csca/checks/`, `tests/` |
| Control catalogue with ISO/IEC 27001:2022 references, validated by tests | ✅ Implemented | `controls.yaml`, `tests/test_models.py` |
| Evidence files and SHA-256 manifest | ✅ Implemented | `evidence.py`, `tests/test_cli_evidence.py` |
| Allow-listed, reversible key deactivation | ✅ Implemented; 🎭 exercised against moto only | `remediation.py` |
| Inventory for Cloud Policy Engine | ✅ Implemented; checked locally against the engine's runtime rules, not in CI | `inventory.py`, `examples/sample-run/inventory.json` |
| Multi-account scanning through AWS Organizations | 📐 Planned | — |
| EC2, KMS and CloudTrail checks | 📐 Planned | — |

**Not claimed:** CIS or SOC 2 mappings, continuous monitoring, automatic S3 remediation.

## 5. Development

```bash
pip install -r requirements-dev.txt
ruff check src tests scripts
pytest -q                       # runs against moto, no AWS account needed
python scripts/sample_run.py --out output/sample
csca verify output/sample

# Optional integration test with OPA on PATH and a sibling checkout
python scripts/check_policy_engine.py ../Cloud-Policy-Engine
```

The synthetic run checks 15 results, including the exact eight expected failures. The integration test checks the exported inventory against three overlapping runtime rules. It requires a failing policy decision for the expected user and bucket. The audit also checks root MFA, which this inventory does not include.

## 6. Known limitations

- moto emulates AWS; it does not apply AWS's default SSE-S3 encryption, so a bare bucket fails `S3.ENCRYPTION` in tests but passes in a real account.
- `S3.TLS_ONLY` requires an explicit Deny for all principals and S3 actions covering the bucket and its objects. It accepts separate statements with only the transport condition. Equivalent policies outside this subset may fail the check.
- `IAM.CONSOLE_MFA` checks that a device is attached, not that the user is forced to use it for every action.
- One account and one region per run.

## 7. Repository map

| Path | What it is |
|---|---|
| [`src/csca/checks/`](src/csca/checks/) | IAM and S3 checks |
| [`src/csca/controls.yaml`](src/csca/controls.yaml) | Control catalogue |
| [`src/csca/models.py`](src/csca/models.py) | `Finding` and the decision rule |
| [`src/csca/evidence.py`](src/csca/evidence.py) | Evidence files and manifest |
| [`src/csca/remediation.py`](src/csca/remediation.py) | Key deactivation |
| [`src/csca/inventory.py`](src/csca/inventory.py) | Runtime inventory for Cloud Policy Engine |
| [`src/csca/cli.py`](src/csca/cli.py) | `csca` command |
| [`tests/`](tests/) | pytest suites against moto |
| [`examples/sample-run/`](examples/sample-run/) | Output of a run against a synthetic account |

## History

The first version (December 2025) was a set of standalone scripts that ran at import time, wrote to fixed paths and had no tests. The MFA check in the remediation script sat inside the wrong branch and never ran, and the key remediation relied on a demo flag and one hard-coded key. This version keeps the same purpose and the same IAM and S3 controls, and turns them into a tested package with evidence output. The earlier sample reports were replaced by the synthetic sample run.

## About

Built by [Ayush Kumar Yadav](https://github.com/Ayush-cloud06) ([ayushcloud.dev](https://www.ayushcloud.dev/)). I design the controls, write the requirements and tests, and review every change; AI coding agents help with the implementation. More in [How I build](https://github.com/Ayush-cloud06#how-i-build).

Related: [Cloud Policy Engine](https://github.com/Ayush-cloud06/Cloud-Policy-Engine) (before deploy) · [AWS Automated Remediation Guardrails](https://github.com/Ayush-cloud06/aws-automated-remediation-guardrails) (after a finding) · [Ayka compliance gate](https://github.com/Ayush-cloud06/Ayka-Secure-Technologies-GmbH) · [Cloud Platform Control Plane](https://github.com/Ayush-cloud06/cloud-platform-control-plane)

## License

[Apache 2.0](LICENSE)
