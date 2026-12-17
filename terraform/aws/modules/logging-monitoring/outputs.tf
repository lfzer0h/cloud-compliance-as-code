output "cloudtrail_arn" {
  description = "ARN of the multi-region compliance CloudTrail."
  value       = aws_cloudtrail.compliance.arn
}

output "audit_log_bucket_name" {
  description = "Name of the KMS-encrypted CloudTrail audit log S3 bucket."
  value       = aws_s3_bucket.audit_logs.bucket
}

output "audit_log_bucket_arn" {
  description = "ARN of the KMS-encrypted CloudTrail audit log S3 bucket."
  value       = aws_s3_bucket.audit_logs.arn
}

output "cloudwatch_log_group_arn" {
  description = "ARN of the encrypted CloudWatch Log Group receiving CloudTrail events."
  value       = aws_cloudwatch_log_group.cloudtrail.arn
}

output "sns_topic_arn" {
  description = "ARN of the encrypted SNS topic for security alerts."
  value       = aws_sns_topic.security_alerts.arn
}

output "guardduty_detector_id" {
  description = "ID of the Amazon GuardDuty detector (null when disabled)."
  value       = var.enable_guardduty ? aws_guardduty_detector.this[0].id : null
}

output "audit_log_object_lock_mode" {
  description = "Active S3 Object Lock mode on the audit log bucket (null when disabled)."
  value       = var.enable_audit_log_object_lock ? var.audit_log_object_lock_mode : null
}

output "inspector_enabled_resource_types" {
  description = "Resource types enabled in Amazon Inspector v2 (empty when disabled)."
  value       = var.enable_inspector ? var.inspector_resource_types : []
}
