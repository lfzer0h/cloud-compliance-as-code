output "vnet_id" {
  description = "Resource ID of the segmented compliance Virtual Network."
  value       = azurerm_virtual_network.compliance.id
}

output "app_subnet_id" {
  description = "Resource ID of the private application subnet."
  value       = azurerm_subnet.app.id
}

output "cde_subnet_id" {
  description = "Resource ID of the isolated CDE subnet."
  value       = azurerm_subnet.cde_isolated.id
}

output "private_endpoint_subnet_id" {
  description = "Resource ID of the dedicated Private Endpoints subnet."
  value       = azurerm_subnet.private_endpoints.id
}

output "key_vault_private_endpoint_id" {
  description = "Resource ID of the Key Vault Private Endpoint."
  value       = azurerm_private_endpoint.key_vault.id
}

output "key_vault_private_dns_zone_id" {
  description = "Resource ID of the Key Vault Private DNS Zone."
  value       = azurerm_private_dns_zone.key_vault.id
}

output "vnet_flow_log_id" {
  description = "Resource ID of the Azure VNet Flow Log (null when disabled)."
  value       = var.enable_vnet_flow_logs ? azurerm_network_watcher_flow_log.vnet[0].id : null
}
