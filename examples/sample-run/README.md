# Sample run (synthetic)

Output of `scripts/sample_run.py`: a full `csca audit` and `csca inventory` against an AWS account **emulated by moto**. The account ID, users and buckets are invented; no real account was scanned.

- `summary.md`: decision and open findings
- `findings.json`, `findings.csv`: every evaluated control, passed ones included
- `manifest.json`: run metadata, counts and SHA-256 of each file
- `inventory.json`: input for the runtime rules in [Cloud Policy Engine](https://github.com/Ayush-cloud06/Cloud-Policy-Engine)

moto does not apply AWS's default SSE-S3 encryption, so `example-public-uploads` shows `S3.ENCRYPTION` as failed; a real account would report it as passed with `AES256`.
