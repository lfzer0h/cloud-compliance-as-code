output "key_vault_id" {
  description = "Resource ID of the compliance Azure Key Vault."
  value       = azurerm_key_vault.compliance.id
}

output "key_vault_name" {
  description = "Name of the compliance Azure Key Vault."
  value       = azurerm_key_vault.compliance.name
}

output "key_vault_uri" {
  description = "HTTPS URI of the compliance Azure Key Vault."
  value       = azurerm_key_vault.compliance.vault_uri
}

output "cmk_key_id" {
  description = "Versioned ID of the RSA-4096 compliance key."
  value       = azurerm_key_vault_key.cmk.id
}

output "cmk_versionless_key_id" {
  description = "Versionless ID of the RSA-4096 compliance key for auto-rotating service bindings."
  value       = azurerm_key_vault_key.cmk.versionless_id
}
