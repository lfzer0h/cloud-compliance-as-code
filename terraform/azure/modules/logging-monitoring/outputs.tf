output "log_analytics_workspace_id" {
  description = "Resource ID of the compliance Log Analytics Workspace."
  value       = azurerm_log_analytics_workspace.compliance.id
}

output "log_analytics_workspace_guid" {
  description = "Workspace GUID of the compliance Log Analytics Workspace (used by Traffic Analytics)."
  value       = azurerm_log_analytics_workspace.compliance.workspace_id
}

output "audit_storage_account_id" {
  description = "Resource ID of the hardened audit archive Storage Account."
  value       = azurerm_storage_account.audit_logs.id
}

output "audit_storage_account_name" {
  description = "Name of the hardened audit archive Storage Account."
  value       = azurerm_storage_account.audit_logs.name
}

output "action_group_id" {
  description = "Resource ID of the Azure Monitor Action Group for security alerts."
  value       = azurerm_monitor_action_group.security_alerts.id
}
