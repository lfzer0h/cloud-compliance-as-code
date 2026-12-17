output "config_recorder_name" {
  description = "Name of the AWS Config recorder (null when externally managed)."
  value       = var.create_config_recorder ? aws_config_configuration_recorder.this[0].name : null
}

output "config_bucket_name" {
  description = "Name of the encrypted AWS Config snapshot bucket (null when recorder is externally managed)."
  value       = var.create_config_recorder ? aws_s3_bucket.config[0].bucket : null
}

output "config_rule_names" {
  description = "List of deployed AWS Config managed rule names."
  value       = [for r in aws_config_config_rule.managed : r.name]
}

output "security_hub_arn" {
  description = "ARN of the AWS Security Hub account resource (null when disabled)."
  value       = var.enable_security_hub ? aws_securityhub_account.this[0].arn : null
}

output "s3_account_public_access_block_enabled" {
  description = "Whether account-wide S3 Public Access Block is enforced."
  value       = var.enable_s3_account_public_access_block
}
