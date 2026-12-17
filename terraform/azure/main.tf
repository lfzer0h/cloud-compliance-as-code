data "azurerm_client_config" "current" {}
data "azurerm_subscription" "current" {}

locals {
  name_prefix       = "${var.project_name}-${var.environment}"
  clean_alnum       = lower(replace(var.project_name, "/[^a-zA-Z0-9]/", ""))
  unique_suffix     = substr(sha256("${data.azurerm_subscription.current.subscription_id}-${var.project_name}-${var.environment}-${var.location}"), 0, 6)
  resource_group_rg = "rg-${local.name_prefix}-${var.location}"

  common_tags = merge(
    {
      Project              = var.project_name
      Environment          = var.environment
      Owner                = var.owner
      CostCenter           = var.cost_center
      DataClassification   = var.data_classification
      ComplianceFrameworks = "ISO27001:2022|PCIDSS:4.0.1|NISTCSF:2.0"
      ManagedBy            = "Terraform"
      Repository           = "cloud-compliance-as-code"
    },
    var.additional_tags
  )
}

resource "azurerm_resource_group" "compliance" {
  name     = local.resource_group_rg
  location = var.location
  tags     = local.common_tags
}

# ------------------------------------------------------------------------------
# Domain 1: Cryptography & Key Management (Azure Key Vault)
# ------------------------------------------------------------------------------
module "cryptography_kv" {
  source = "./modules/cryptography-kv"

  name_prefix                         = local.name_prefix
  clean_prefix                        = local.clean_alnum
  unique_suffix                       = local.unique_suffix
  resource_group_name                 = azurerm_resource_group.compliance.name
  location                            = azurerm_resource_group.compliance.location
  tenant_id                           = data.azurerm_client_config.current.tenant_id
  deployer_object_id                  = data.azurerm_client_config.current.object_id
  sku_name                            = var.key_vault_sku_name
  soft_delete_retention_days          = var.key_vault_soft_delete_retention_days
  public_network_access_enabled       = var.key_vault_public_network_access_enabled
  allowed_ip_ranges                   = var.key_vault_allowed_ip_ranges
  assign_deployer_crypto_officer_role = var.assign_deployer_crypto_officer_role
  tags                                = local.common_tags
}

# ------------------------------------------------------------------------------
# Domain 2: Logging, Monitoring & Detection
# ------------------------------------------------------------------------------
module "logging_monitoring" {
  source = "./modules/logging-monitoring"

  name_prefix         = local.name_prefix
  clean_prefix        = local.clean_alnum
  unique_suffix       = local.unique_suffix
  resource_group_name = azurerm_resource_group.compliance.name
  resource_group_id   = azurerm_resource_group.compliance.id
  location            = azurerm_resource_group.compliance.location
  key_vault_id        = module.cryptography_kv.key_vault_id
  log_retention_days  = var.log_retention_days
  alert_email_address = var.alert_email_address
  tags                = local.common_tags
}

# ------------------------------------------------------------------------------
# Domain 3: Governance & Continuous Policy Compliance
# ------------------------------------------------------------------------------
module "governance_policy" {
  source = "./modules/governance-policy"

  name_prefix               = local.name_prefix
  resource_group_id         = azurerm_resource_group.compliance.id
  location                  = azurerm_resource_group.compliance.location
  required_tag_names        = var.required_tag_names
  policy_enforcement_mode   = var.policy_enforcement_mode
  enable_defender_for_cloud = var.enable_defender_for_cloud
  security_contact_email    = var.alert_email_address
  tags                      = local.common_tags
}

# ------------------------------------------------------------------------------
# Domain 4: Identity & Access Management (Least-Privilege RBAC & Locks)
# ------------------------------------------------------------------------------
module "identity_access" {
  source = "./modules/identity-access"

  name_prefix            = local.name_prefix
  resource_group_name    = azurerm_resource_group.compliance.name
  resource_group_id      = azurerm_resource_group.compliance.id
  location               = azurerm_resource_group.compliance.location
  key_vault_id           = module.cryptography_kv.key_vault_id
  auditor_principal_ids  = var.auditor_principal_ids
  operator_principal_ids = var.operator_principal_ids
  enable_delete_lock     = var.enable_delete_lock
  tags                   = local.common_tags
}

# ------------------------------------------------------------------------------
# Domain 5: Network Security & Private Connectivity
# ------------------------------------------------------------------------------
module "network_security" {
  source = "./modules/network-security"

  name_prefix                         = local.name_prefix
  resource_group_name                 = azurerm_resource_group.compliance.name
  location                            = azurerm_resource_group.compliance.location
  key_vault_id                        = module.cryptography_kv.key_vault_id
  vnet_address_space                  = var.vnet_address_space
  app_subnet_prefix                   = var.app_subnet_prefix
  cde_subnet_prefix                   = var.cde_subnet_prefix
  private_endpoint_subnet_cidr        = var.private_endpoint_subnet_cidr
  allowed_https_source_prefix         = var.allowed_https_source_prefix
  enable_vnet_flow_logs               = var.enable_vnet_flow_logs
  network_watcher_name                = var.network_watcher_name
  network_watcher_resource_group_name = var.network_watcher_resource_group_name
  audit_storage_account_id            = module.logging_monitoring.audit_storage_account_id
  log_analytics_workspace_id          = module.logging_monitoring.log_analytics_workspace_id
  log_analytics_workspace_guid        = module.logging_monitoring.log_analytics_workspace_guid
  flow_log_retention_days             = var.flow_log_retention_days
  tags                                = local.common_tags
}
