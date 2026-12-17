output "security_auditor_role_definition_id" {
  description = "Resource ID of the custom Cloud Security Auditor RBAC role."
  value       = azurerm_role_definition.security_auditor.role_definition_resource_id
}

output "compliance_operator_role_definition_id" {
  description = "Resource ID of the custom Compliance Remediation Operator RBAC role."
  value       = azurerm_role_definition.compliance_operator.role_definition_resource_id
}

output "workload_identity_id" {
  description = "Resource ID of the passwordless User-Assigned Managed Identity."
  value       = azurerm_user_assigned_identity.compliance_workload.id
}

output "workload_identity_principal_id" {
  description = "Entra ID Principal ID of the User-Assigned Managed Identity."
  value       = azurerm_user_assigned_identity.compliance_workload.principal_id
}

output "workload_identity_client_id" {
  description = "Client ID of the User-Assigned Managed Identity."
  value       = azurerm_user_assigned_identity.compliance_workload.client_id
}
