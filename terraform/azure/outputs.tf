output "resource_group_name" {
  description = "Name of the Azure compliance Resource Group."
  value       = azurerm_resource_group.compliance.name
}

output "resource_group_id" {
  description = "Resource ID of the Azure compliance Resource Group."
  value       = azurerm_resource_group.compliance.id
}

output "key_vault_id" {
  description = "Resource ID of the compliance Azure Key Vault."
  value       = module.cryptography_kv.key_vault_id
}

output "key_vault_uri" {
  description = "Vault URI of the compliance Azure Key Vault."
  value       = module.cryptography_kv.key_vault_uri
}

output "cmk_key_id" {
  description = "Versioned Key ID of the RSA-4096 compliance Customer-Managed Key."
  value       = module.cryptography_kv.cmk_key_id
}

output "log_analytics_workspace_id" {
  description = "Resource ID of the compliance Log Analytics Workspace."
  value       = module.logging_monitoring.log_analytics_workspace_id
}

output "audit_storage_account_id" {
  description = "Resource ID of the TLS 1.2 audit log archive Storage Account."
  value       = module.logging_monitoring.audit_storage_account_id
}

output "policy_initiative_id" {
  description = "Resource ID of the custom Multi-Framework Azure Policy Initiative."
  value       = module.governance_policy.policy_initiative_id
}

output "policy_assignment_id" {
  description = "Resource ID of the Resource Group Azure Policy assignment."
  value       = module.governance_policy.policy_assignment_id
}

output "workload_managed_identity_principal_id" {
  description = "Principal ID of the passwordless User-Assigned Managed Identity."
  value       = module.identity_access.workload_identity_principal_id
}

output "security_auditor_role_definition_id" {
  description = "ID of the custom least-privilege Cloud Security Auditor RBAC role."
  value       = module.identity_access.security_auditor_role_definition_id
}

output "vnet_id" {
  description = "Resource ID of the segmented compliance Virtual Network."
  value       = module.network_security.vnet_id
}

output "key_vault_private_endpoint_id" {
  description = "Resource ID of the Private Endpoint connecting to Azure Key Vault."
  value       = module.network_security.key_vault_private_endpoint_id
}

output "vnet_flow_log_id" {
  description = "Resource ID of the Azure VNet Flow Log (null when disabled)."
  value       = module.network_security.vnet_flow_log_id
}

output "compliance_metadata" {
  description = "Summary of mapped frameworks and baseline deployment metadata."
  value = {
    frameworks = ["ISO/IEC 27001:2022", "PCI DSS v4.0.1", "NIST CSF 2.0"]
    location   = azurerm_resource_group.compliance.location
    prefix     = local.name_prefix
  }
}
