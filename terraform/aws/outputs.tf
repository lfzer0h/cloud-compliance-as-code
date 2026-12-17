output "kms_key_arn" {
  description = "ARN of the central customer-managed KMS key used across compliance services."
  value       = module.cryptography_kms.kms_key_arn
}

output "kms_key_id" {
  description = "Key ID of the central customer-managed KMS key."
  value       = module.cryptography_kms.kms_key_id
}

output "cloudtrail_arn" {
  description = "ARN of the multi-region compliance CloudTrail."
  value       = module.logging_monitoring.cloudtrail_arn
}

output "audit_log_bucket_name" {
  description = "Name of the KMS-encrypted S3 audit log archive bucket."
  value       = module.logging_monitoring.audit_log_bucket_name
}

output "security_alerts_sns_topic_arn" {
  description = "ARN of the encrypted SNS topic receiving CIS/PCI critical security alarms."
  value       = module.logging_monitoring.sns_topic_arn
}

output "guardduty_detector_id" {
  description = "ID of the Amazon GuardDuty detector (null if disabled)."
  value       = module.logging_monitoring.guardduty_detector_id
}

output "audit_log_object_lock_mode" {
  description = "Active S3 Object Lock WORM mode on the audit log bucket (null if disabled)."
  value       = module.logging_monitoring.audit_log_object_lock_mode
}

output "inspector_enabled_resource_types" {
  description = "Resource types continuously scanned by Amazon Inspector v2."
  value       = module.logging_monitoring.inspector_enabled_resource_types
}

output "config_recorder_name" {
  description = "Name of the AWS Config configuration recorder (null if externally managed)."
  value       = module.governance_config.config_recorder_name
}

output "config_rule_names" {
  description = "List of deployed AWS Config managed compliance rule names."
  value       = module.governance_config.config_rule_names
}

output "s3_account_public_access_block_enabled" {
  description = "Whether account-wide S3 Public Access Block is enforced."
  value       = module.governance_config.s3_account_public_access_block_enabled
}

output "ebs_default_encryption_enabled" {
  description = "Whether regional EBS default encryption with the compliance CMK is enforced."
  value       = module.cryptography_kms.ebs_default_encryption_enabled
}

output "permission_boundary_arn" {
  description = "ARN of the IAM permission boundary policy protecting compliance guardrails."
  value       = module.identity_access.permission_boundary_arn
}

output "security_auditor_role_arn" {
  description = "ARN of the MFA-enforced Security Auditor IAM role (null if no trusted principals provided)."
  value       = module.identity_access.security_auditor_role_arn
}

output "breakglass_responder_role_arn" {
  description = "ARN of the MFA-enforced Break-Glass Incident Responder IAM role (null if no trusted principals provided)."
  value       = module.identity_access.breakglass_responder_role_arn
}

output "vpc_id" {
  description = "ID of the segmented compliance VPC."
  value       = module.network_security.vpc_id
}

output "cde_subnet_ids" {
  description = "IDs of the isolated CDE subnets (no internet route)."
  value       = module.network_security.cde_subnet_ids
}

output "vpc_flow_log_id" {
  description = "ID of the VPC Flow Log publishing to KMS-encrypted CloudWatch Logs."
  value       = module.network_security.vpc_flow_log_id
}

output "compliance_metadata" {
  description = "Summary of mapped frameworks and baseline deployment metadata."
  value = {
    frameworks = ["ISO/IEC 27001:2022", "PCI DSS v4.0.1", "NIST CSF 2.0"]
    region     = data.aws_region.current.name
    prefix     = local.name_prefix
  }
}
