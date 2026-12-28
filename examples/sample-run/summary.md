# Audit summary

- Decision: **fail**
- Account: ********9012, region eu-central-1
- Services: iam, s3
- Checks evaluated: 15, could not evaluate: 0
- Failed: HIGH 4, MEDIUM 3, LOW 1

| Severity | Control | Resource | Status | ISO 27001:2022 | Finding |
|---|---|---|---|---|---|
| HIGH | IAM.CONSOLE_MFA | example-admin | FAIL | A.8.5 | Console access without MFA |
| HIGH | IAM.ROOT_MFA | root | FAIL | A.8.2, A.8.5 | Root user has no MFA device |
| HIGH | S3.PUBLIC_ACCESS_BLOCK | example-public-uploads | FAIL | A.8.3, A.8.12 | Public access block settings off: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets |
| HIGH | S3.PUBLIC_ACL | example-public-uploads | FAIL | A.8.3, A.8.12 | ACL grants READ to a public group |
| MEDIUM | S3.ENCRYPTION | example-public-uploads | FAIL | A.8.24 | No default encryption configured |
| MEDIUM | S3.TLS_ONLY | example-app-data | FAIL | A.8.24, A.8.20 | No policy statement denies non-TLS requests |
| MEDIUM | S3.TLS_ONLY | example-public-uploads | FAIL | A.8.24, A.8.20 | No policy statement denies non-TLS requests |
| LOW | S3.VERSIONING | example-public-uploads | FAIL | A.8.13 | Versioning is Disabled |
