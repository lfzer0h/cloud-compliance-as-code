# AWS Module: `logging-monitoring`

## Purpose

Implements centralized, tamper-resistant audit logging, continuous threat detection, and real-time security alerting using:
- Multi-region **AWS CloudTrail** with SHA-256 log file integrity validation and KMS encryption.
- Dedicated KMS-encrypted **S3 Audit Log Archive** (versioned, **S3 Object Lock WORM immutability**, public access blocked, TLS-only policy, server access logged, 365+ day lifecycle).
- Encrypted **CloudWatch Logs** integration with **5 CIS/PCI Metric Filters & Alarms** routed to an encrypted **SNS** topic (root usage, IAM policy changes, CloudTrail tampering, KMS key disabling/deletion, unauthorized API calls).
- **Amazon GuardDuty** (S3 Data Events + EBS Malware Protection) and **Amazon Inspector v2** (continuous EC2, ECR, and Lambda vulnerability scanning).

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.8.15 (Logging), A.8.16 (Monitoring activities) | Captures all control-plane activity across regions, protects log integrity, and alerts on anomalous or unauthorized behavior. |
| **PCI DSS v4.0.1** | 10.2.1, 10.3.1–10.3.4, 10.4.1, 10.5.1, 11.5.2 | Retains encrypted audit trails for >= 365 days, enforces log file integrity validation, alerts on critical security events, and enables threat detection. |
| **NIST CSF 2.0** | PR.PS-04, DE.CM-01, DE.CM-06, DE.CM-09, DE.AE-02 | Generates and protects audit records, monitors cloud APIs and storage events, and triggers real-time incident notifications. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `kms_key_arn` | `string` | — | Central KMS CMK ARN for encryption |
| `log_retention_days` | `number` | `365` | Log retention in days (>= 365 required) |
| `alert_email` | `string` | `null` | Optional SOC email subscribed to SNS |
| `enable_guardduty` | `bool` | `true` | Toggle GuardDuty detector creation |

## Outputs

| Name | Description |
|---|---|
| `cloudtrail_arn` | ARN of the multi-region CloudTrail |
| `audit_log_bucket_name` | Name of the audit log S3 bucket |
| `cloudwatch_log_group_arn` | ARN of the CloudTrail CloudWatch Log Group |
| `sns_topic_arn` | ARN of the encrypted security alert SNS topic |
| `guardduty_detector_id` | GuardDuty detector ID (or `null`) |

## Operational Considerations & Limitations

- **SNS Email Confirmation:** When `alert_email` is set, AWS requires the recipient to manually click the confirmation link before alerts are delivered.
- **S3 Object Lock (WORM):** For strict immutable compliance (PCI DSS 10.3.2 / SEC 17a-4), consider enabling S3 Object Lock (`COMPLIANCE` or `GOVERNANCE` mode) at bucket creation time.
- **Organization GuardDuty:** Set `enable_guardduty = false` if GuardDuty is managed by an AWS Organizations delegated administrator account.
