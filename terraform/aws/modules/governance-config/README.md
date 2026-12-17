# AWS Module: `governance-config`

## Purpose

Establishes continuous configuration compliance and security posture management via:
- **AWS Config** recorder (`all_supported = true`, `include_global_resource_types = true`), KMS-encrypted delivery bucket, and 6-hour snapshot delivery.
- **8 AWS Config Managed Rules** mapped directly to common controls (S3 public read, S3 SSL enforcement, EBS encryption, CloudTrail enabled, root access key check, root MFA, restricted SSH, KMS key deletion).
- **AWS Security Hub** with configurable subscriptions to CIS AWS Foundations Benchmark, AWS Foundational Security Best Practices, and PCI DSS.
- **Account-Wide S3 Public Access Block** (`aws_s3_account_public_access_block`) preventing accidental public S3 exposure across the entire AWS account.

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.5.9 (Inventory of assets), A.5.36 (Compliance with policies), A.8.9 (Configuration management) | Continuously tracks configuration baselines and flags drift against hardened security rules. |
| **PCI DSS v4.0.1** | 2.2.1, 2.2.2, 11.5.1, 12.1.1, 12.5.1 | Automates configuration hardening checks, asset inventory recording, and PCI posture aggregation. |
| **NIST CSF 2.0** | ID.AM-01, GV.OC-03, GV.OV-03, PR.PS-01 | Maintains an automated asset inventory and continuous compliance oversight against regulatory standards. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `kms_key_arn` | `string` | — | KMS CMK ARN for Config snapshot encryption |
| `create_config_recorder` | `bool` | `true` | Set `false` if Control Tower or another stack already manages the regional recorder |
| `enable_security_hub` | `bool` | `true` | Enable AWS Security Hub |
| `pci_dss_standard_arn_version` | `string` | `"3.2.1"` | PCI DSS standard version ARN segment in Security Hub |

## Outputs

| Name | Description |
|---|---|
| `config_recorder_name` | AWS Config recorder name (or `null`) |
| `config_bucket_name` | Encrypted Config snapshot S3 bucket name (or `null`) |
| `config_rule_names` | List of deployed Config rule names |
| `security_hub_arn` | AWS Security Hub ARN (or `null`) |

## Operational Considerations & Limitations

- **Regional Recorder Limit:** AWS permits only one Config recorder per region per account. If an existing recorder is present, set `create_config_recorder = false` (the managed Config rules will still attach to the active recorder).
- **Security Hub Standard ARNs:** Verify exact standard versions available in your target region before `terraform plan`/`apply` by running `aws securityhub describe-standards`. For example, CIS v3.0.0 or newer PCI DSS standard ARNs vary by region and AWS release timeline.
- **Cost Awareness:** Recording all supported resources globally incurs per-configuration-item AWS Config charges; in multi-region deployments, set `include_global_resource_types = true` in only one primary region.
