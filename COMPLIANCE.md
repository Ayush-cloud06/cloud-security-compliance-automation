# Controls and evidence

This tool evaluates ten AWS IAM and S3 checks mapped to eight distinct Annex A controls. Each control has one entry in [`src/csca/controls.yaml`](src/csca/controls.yaml); that entry, not the check code, sets the severity and the ISO/IEC 27001:2022 Annex A references. A test fails if an entry is incomplete or cites a control that is not in Annex A.

## Controls

| Control | Severity | ISO 27001:2022 | Mode | What is checked |
|---|---|---|---|---|
| `IAM.ROOT_MFA` | HIGH | A.8.2, A.8.5 | detect | Root user has MFA (`GetAccountSummary`) |
| `IAM.ROOT_ACCESS_KEYS` | HIGH | A.8.2, A.5.17 | detect | Root user has no access keys |
| `IAM.CONSOLE_MFA` | HIGH | A.8.5 | detect | Every user with a console password has an MFA device |
| `IAM.KEY_ROTATION` | MEDIUM | A.5.17 | suggest | Active access keys are at most 90 days old |
| `IAM.KEY_EXPIRED` | HIGH | A.5.17, A.8.5 | remediate | No active access key is older than 180 days |
| `S3.PUBLIC_ACCESS_BLOCK` | HIGH | A.8.3, A.8.12 | suggest | All four settings on, at bucket or account level |
| `S3.PUBLIC_ACL` | HIGH | A.8.3, A.8.12 | suggest | No ACL grant to AllUsers or AuthenticatedUsers |
| `S3.ENCRYPTION` | MEDIUM | A.8.24 | suggest | Default encryption configured; the algorithm is recorded |
| `S3.TLS_ONLY` | MEDIUM | A.8.24, A.8.20 | suggest | Bucket policy denies requests with `aws:SecureTransport = false` |
| `S3.VERSIONING` | LOW | A.8.13 | suggest | Versioning enabled |

**Modes.** *detect*: reported only. *suggest*: reported with a recommendation. *remediate*: an allow-listed, reversible remediation command exists.

## Decisions

| Result | Meaning | Exit code |
|---|---|---|
| `fail` | At least one HIGH control failed | 1 |
| `warn` | A MEDIUM control failed, or a check could not run (status `ERROR`) | 2 |
| `pass` | Nothing above; LOW failures are reported but do not change the result | 0 |
| error | No usable credentials or AWS unreachable | 3 |

A check that cannot run (for example `AccessDenied` on one bucket) records `ERROR` for that resource and the audit continues. `ERROR` is never counted as a pass.

## Remediation

Only `IAM.KEY_EXPIRED` has a remediation, and it is deliberately narrow:

- It **deactivates** keys, it does not delete them. A deactivated key can be switched back on in one call if a workload still needs it.
- It only touches users named with `--allow-user`.
- Without `--enforce` it changes nothing and logs what it would do.
- Every decision goes to `remediation-log.json`, with the key ID masked to its last four characters.

S3 controls stay suggest-only by design. Blocking public access on a bucket that serves content can break a production workload, so that change belongs in reviewed infrastructure code, where a plan gate such as [Cloud Policy Engine](https://github.com/Ayush-cloud06/Cloud-Policy-Engine) checks it.

## Evidence

Each `csca audit` run writes to `--out`:

| File | Content |
|---|---|
| `findings.json` | Every evaluated control (passed ones too), with severity, ISO references, evidence values and timestamp |
| `findings.csv` | The same, flattened for a spreadsheet |
| `summary.md` | Decision, counts and the open findings |
| `manifest.json` | Tool version, masked account ID, region, services, start and end time, counts, decision, SHA-256 of the three files above |

Access key IDs appear only as their last four characters, and the account ID as its last four digits. The SHA-256 values show whether a file changed after the run; they travel with the files, so they prove integrity, not who produced them.

Run `csca verify examples/sample-run` without credentials to check all three digests, reproduce the decision and counts from the findings, and compare the CSV and summary against the JSON. Use the same control catalogue as the audit. Exit 0 means the bundle is internally consistent, even when the audit decision is fail. Invalid evidence exits 3. Inventory is a separate export outside this manifest.

When account-level public access settings cannot be read, the bucket settings can still establish all four blocks. Otherwise the finding is ERROR. A confirmed missing configuration contributes no blocks. Inventory export stops on denied reads so a downstream policy cannot mistake an unreadable login profile for a user without console access.

## Out of scope

CloudTrail activity analysis, organization-wide scanning across accounts, and automatic S3 changes.
