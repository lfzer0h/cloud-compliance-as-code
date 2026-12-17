output "policy_initiative_id" {
  description = "Resource ID of the custom Multi-Framework Azure Policy Set Definition."
  value       = azurerm_policy_set_definition.compliance_baseline.id
}

output "policy_assignment_id" {
  description = "Resource ID of the Resource Group Azure Policy assignment."
  value       = azurerm_resource_group_policy_assignment.compliance_baseline.id
}

output "custom_policy_definition_ids" {
  description = "Map of deployed custom Azure Policy definition IDs."
  value = {
    storage_https_only     = azurerm_policy_definition.storage_https_only.id
    storage_min_tls12      = azurerm_policy_definition.storage_min_tls12.id
    kv_purge_protection    = azurerm_policy_definition.kv_purge_protection.id
    require_compliance_tag = azurerm_policy_definition.require_compliance_tag.id
  }
}
