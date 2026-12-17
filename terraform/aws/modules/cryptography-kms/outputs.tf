output "kms_key_arn" {
  description = "ARN of the compliance customer-managed KMS key."
  value       = aws_kms_key.compliance.arn
}

output "kms_key_id" {
  description = "Unique ID of the compliance customer-managed KMS key."
  value       = aws_kms_key.compliance.key_id
}

output "kms_alias_arn" {
  description = "ARN of the KMS key alias."
  value       = aws_kms_alias.compliance.arn
}

output "kms_alias_name" {
  description = "Alias name of the KMS key."
  value       = aws_kms_alias.compliance.name
}

output "ebs_default_encryption_enabled" {
  description = "Whether regional EBS encryption by default is enforced with the compliance CMK."
  value       = var.enable_ebs_default_encryption
}
