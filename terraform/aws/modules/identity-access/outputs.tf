output "permission_boundary_arn" {
  description = "ARN of the compliance IAM permission boundary policy."
  value       = aws_iam_policy.compliance_permission_boundary.arn
}

output "access_analyzer_arn" {
  description = "ARN of the account-level IAM Access Analyzer (null when disabled)."
  value       = var.enable_access_analyzer ? aws_accessanalyzer_analyzer.account[0].arn : null
}

output "security_auditor_role_arn" {
  description = "ARN of the MFA-enforced Security Auditor role (null if no trusted principals configured)."
  value       = local.create_auditor_role ? aws_iam_role.security_auditor[0].arn : null
}

output "breakglass_responder_role_arn" {
  description = "ARN of the MFA-enforced Break-Glass Incident Responder role (null if no trusted principals configured)."
  value       = local.create_breakglass_role ? aws_iam_role.breakglass_responder[0].arn : null
}
