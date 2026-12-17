locals {
  # Azure Key Vault names must be globally unique and 3-24 alphanumeric/hyphen chars
  key_vault_name = "kv-${substr(var.clean_prefix, 0, 10)}-${var.unique_suffix}"
  cmk_key_type   = var.sku_name == "premium" ? "RSA-HSM" : "RSA"
}

resource "azurerm_key_vault" "compliance" {
  # checkov:skip=CKV2_AZURE_32:Private Endpoint (azurerm_private_endpoint.key_vault) is provisioned and bound in module.network_security.
  name                          = local.key_vault_name
  location                      = var.location
  resource_group_name           = var.resource_group_name
  tenant_id                     = var.tenant_id
  sku_name                      = var.sku_name
  rbac_authorization_enabled    = true
  soft_delete_retention_days    = var.soft_delete_retention_days
  purge_protection_enabled      = true
  public_network_access_enabled = var.public_network_access_enabled
  enabled_for_disk_encryption   = true

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
    ip_rules       = var.allowed_ip_ranges
  }

  tags = merge(var.tags, {
    ControlDomain = "Cryptography"
  })
}

# Grant deployer Key Vault Crypto Officer via RBAC so Terraform can create & manage keys
resource "azurerm_role_assignment" "deployer_crypto_officer" {
  count                = var.assign_deployer_crypto_officer_role ? 1 : 0
  scope                = azurerm_key_vault.compliance.id
  role_definition_name = "Key Vault Crypto Officer"
  principal_id         = var.deployer_object_id
}

# Customer-Managed RSA-4096 Key with Automated Rotation Policy
resource "azurerm_key_vault_key" "cmk" {
  # checkov:skip=CKV_AZURE_40:Key expiration and lifecycle rotation are managed dynamically via rotation_policy (expire_after = P1Y) rather than a static timestamp that causes Terraform plan drift.
  name         = "${var.name_prefix}-compliance-cmk"
  key_vault_id = azurerm_key_vault.compliance.id
  key_type     = local.cmk_key_type
  key_size     = 4096

  key_opts = [
    "decrypt",
    "encrypt",
    "sign",
    "unwrapKey",
    "verify",
    "wrapKey"
  ]

  rotation_policy {
    automatic {
      time_before_expiry = "P30D"
    }

    expire_after         = "P1Y"
    notify_before_expiry = "P30D"
  }

  tags = merge(var.tags, {
    ControlDomain = "Cryptography"
  })

  depends_on = [azurerm_role_assignment.deployer_crypto_officer]
}
