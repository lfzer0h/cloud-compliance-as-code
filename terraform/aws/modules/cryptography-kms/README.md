# AWS Module: `cryptography-kms`

## Purpose

Provisions a central **AWS KMS Customer-Managed Key (CMK)** with automated cryptographic rotation, a 30-day deletion protection window, regional **EBS Encryption by Default** bound to the CMK (`aws_ebs_encryption_by_default` + `aws_ebs_default_kms_key`), and a least-privilege key policy scoped to the current AWS account and authorized logging/governance services (CloudTrail, CloudWatch Logs, SNS, AWS Config).

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.8.24 (Use of cryptography), A.5.15 (Access control) | Enforces AES-256-GCM CMK encryption, automated rotation, and strict key policy separation between administrators and cloud services. |
| **PCI DSS v4.0.1** | 3.5.1, 3.6.1, 3.6.1.1, 3.7.1–3.7.4 | Provides customer-controlled key lifecycle, automated rotation (`rotation_period_in_days`), and restricted key access via `aws:SourceAccount` and `kms:EncryptionContext` conditions. |
| **NIST CSF 2.0** | PR.DS-01, PR.DS-11, PR.AA-05 | Protects data-at-rest keys with recovery windows (`deletion_window_in_days = 30`) and least-privilege access policies. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | `string` | — | Resource naming prefix |
| `account_id` | `string` | — | 12-digit AWS account ID for policy scoping |
| `aws_region` | `string` | — | AWS region for service principal scoping |
| `deletion_window_in_days` | `number` | `30` | Key deletion recovery window (7–30 days) |
| `rotation_period_in_days` | `number` | `365` | Automatic rotation interval (90–365 days) |
| `key_admin_arns` | `list(string)` | `[]` | Dedicated IAM ARNs for key administration |

## Outputs

| Name | Description |
|---|---|
| `kms_key_arn` | ARN of the compliance KMS CMK |
| `kms_key_id` | ID of the compliance KMS CMK |
| `kms_alias_arn` | ARN of the KMS key alias |
| `kms_alias_name` | Alias name of the KMS key |

## Operational Considerations & Limitations

- **Provider Requirement:** `rotation_period_in_days` requires `hashicorp/aws >= 5.47.0` (satisfied by the root constraint `~> 5.80`).
- **Key Separation at Scale:** This baseline uses one shared compliance CMK for CloudTrail, CloudWatch Logs, SNS, and Config. High-isolation regulated environments (e.g., strict CDE vs. non-CDE separation) should instantiate this module once per trust boundary.
- **Root Delegation Statement:** Retains `arn:aws:iam::<account_id>:root` to prevent irreversible key lockout; access for IAM principals still requires explicit IAM policies or `key_admin_arns`.
