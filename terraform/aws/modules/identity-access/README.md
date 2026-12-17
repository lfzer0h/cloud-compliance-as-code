# AWS Module: `identity-access`

## Purpose

Enforces foundational IAM security controls and least-privilege separation of duties:
- **Hardened IAM Account Password Policy** (min 14 chars, complexity required, 90-day expiry, 24-password history).
- **IAM Access Analyzer** (`ACCOUNT` scope) to continuously identify unintended external resource sharing.
- **Compliance Permission Boundary** explicitly denying tampering with CloudTrail, AWS Config, GuardDuty, Security Hub, KMS keys, S3 Public Access Blocks, and boundary removal.
- **MFA-Enforced Roles** for `security-auditor` (read-only `SecurityAudit`) and `breakglass-responder` (1-hour scoped containment), created only when explicit trusted principal ARNs are provided.

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.5.15, A.5.16, A.5.17, A.5.18, A.8.2, A.8.5 | Enforces strong authentication (MFA + password policy), least-privilege role separation, and continuous external-access review. |
| **PCI DSS v4.0.1** | 7.2.1–7.2.5, 8.2.1, 8.3.1, 8.3.6, 8.3.7, 8.6.1 | Enforces password strength/history, short-lived STS role assumption with MFA, and prevents privilege escalation. |
| **NIST CSF 2.0** | PR.AA-01, PR.AA-03, PR.AA-05, DE.CM-03 | Implements identity governance, MFA enforcement, least privilege, and external access anomaly discovery. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `minimum_password_length` | `number` | `14` | Minimum IAM password length (12–128) |
| `max_password_age` | `number` | `90` | Maximum password age in days (1–90) |
| `password_reuse_prevention` | `number` | `24` | Password history size (4–24) |
| `trusted_auditor_principal_arns` | `list(string)` | `[]` | Trusted IAM ARNs for Auditor role |
| `trusted_breakglass_principal_arns` | `list(string)` | `[]` | Trusted IAM ARNs for Break-Glass role |
| `enable_access_analyzer` | `bool` | `true` | Enable account-level Access Analyzer |

## Outputs

| Name | Description |
|---|---|
| `permission_boundary_arn` | ARN of the anti-tampering IAM permission boundary |
| `access_analyzer_arn` | ARN of the IAM Access Analyzer (or `null`) |
| `security_auditor_role_arn` | ARN of the Security Auditor role (or `null`) |
| `breakglass_responder_role_arn` | ARN of the Break-Glass Responder role (or `null`) |

## Operational Considerations & Limitations

- **Prefer Federation Over IAM Users:** In production, human access should be federated via AWS IAM Identity Center (SSO) with hardware MFA. The account password policy acts as defense-in-depth for any legacy or break-glass IAM users.
- **Role Creation Guard:** Auditor and Break-Glass roles are intentionally skipped when their trusted principal ARN lists are empty, preventing accidental over-broad trust policies.
- **Organization-Level SCPs:** Permission boundaries protect individual roles within an account; in multi-account AWS Organizations, complement this module with Service Control Policies (SCPs).
