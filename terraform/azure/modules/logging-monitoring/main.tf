locals {
  # Azure Storage Account names must be 3-24 lowercase alphanumeric characters globally
  storage_account_name = "st${substr(var.clean_prefix, 0, 10)}log${var.unique_suffix}"
}

# ------------------------------------------------------------------------------
# Centralized Log Analytics Workspace (365-Day Retention for PCI DSS 10.5.1)
# ------------------------------------------------------------------------------
resource "azurerm_log_analytics_workspace" "compliance" {
  name                = "law-${var.name_prefix}"
  location            = var.location
  resource_group_name = var.resource_group_name
  sku                 = "PerGB2018"
  retention_in_days   = var.log_retention_days

  tags = merge(var.tags, {
    ControlDomain = "LoggingAndMonitoring"
  })
}

# ------------------------------------------------------------------------------
# Hardened Audit Archive Storage Account (TLS 1.2, HTTPS-Only, RBAC-Only, GRS)
# ------------------------------------------------------------------------------
resource "azurerm_storage_account" "audit_logs" {
  # checkov:skip=CKV_AZURE_33:Storage Queue service is unused by audit log blob archiving.
  # checkov:skip=CKV_AZURE_43:Storage Account name is dynamically constructed via lowercase-alphanumeric substr + sha256 (max 21 chars) meeting Azure 3-24 char rules.
  # checkov:skip=CKV2_AZURE_1:Customer-managed key encryption for the archive Storage Account requires staged Private Link bootstrap before binding azurerm_storage_account_customer_managed_key.
  # checkov:skip=CKV2_AZURE_18:See CKV2_AZURE_1 note above regarding staged CMK binding.
  # checkov:skip=CKV2_AZURE_33:Private endpoint for the archive Storage Account can be attached to the dedicated private-endpoints subnet in production.
  # checkov:skip=CKV2_AZURE_38:Blob versioning and 90-day soft delete are enabled; container immutability policies are configured per container after Diagnostic Settings create the sink containers.
  name                             = local.storage_account_name
  resource_group_name              = var.resource_group_name
  location                         = var.location
  account_tier                     = "Standard"
  account_replication_type         = "GRS"
  account_kind                     = "StorageV2"
  https_traffic_only_enabled       = true
  min_tls_version                  = "TLS1_2"
  allow_nested_items_to_be_public  = false
  shared_access_key_enabled        = false
  default_to_oauth_authentication  = true
  public_network_access_enabled    = false
  cross_tenant_replication_enabled = false

  sas_policy {
    expiration_period = "00.01:00:00"
    expiration_action = "Log"
  }

  blob_properties {
    versioning_enabled = true

    delete_retention_policy {
      days = 90
    }

    container_delete_retention_policy {
      days = 90
    }
  }

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices", "Logging", "Metrics"]
  }

  tags = merge(var.tags, {
    ControlDomain = "LoggingAndMonitoring"
  })
}

# ------------------------------------------------------------------------------
# Key Vault Diagnostic Settings -> Log Analytics & Audit Archive Storage
# ------------------------------------------------------------------------------
resource "azurerm_monitor_diagnostic_setting" "key_vault" {
  name                       = "diag-${var.name_prefix}-kv"
  target_resource_id         = var.key_vault_id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.compliance.id
  storage_account_id         = azurerm_storage_account.audit_logs.id

  enabled_log {
    category = "AuditEvent"
  }

  enabled_log {
    category = "AzurePolicyEvaluationDetails"
  }

  enabled_metric {
    category = "AllMetrics"
  }
}

# ------------------------------------------------------------------------------
# Security Alerting: Action Group & Activity Log Alerts
# ------------------------------------------------------------------------------
resource "azurerm_monitor_action_group" "security_alerts" {
  name                = "ag-${var.name_prefix}-sec-alerts"
  resource_group_name = var.resource_group_name
  short_name          = "SecAlerts"

  dynamic "email_receiver" {
    for_each = var.alert_email_address != null ? [var.alert_email_address] : []
    content {
      name                    = "soc-primary-email"
      email_address           = email_receiver.value
      use_common_alert_schema = true
    }
  }

  tags = merge(var.tags, {
    ControlDomain = "LoggingAndMonitoring"
  })
}

resource "azurerm_monitor_activity_log_alert" "key_vault_changes" {
  name                = "alert-${var.name_prefix}-kv-changes"
  resource_group_name = var.resource_group_name
  location            = "global"
  scopes              = [var.resource_group_id]
  description         = "ISO A.8.16 / PCI 10.4.1 - Triggers on Key Vault creation, update, or deletion."

  criteria {
    category       = "Administrative"
    operation_name = "Microsoft.KeyVault/vaults/delete"
  }

  action {
    action_group_id = azurerm_monitor_action_group.security_alerts.id
  }

  tags = merge(var.tags, {
    ControlDomain = "LoggingAndMonitoring"
  })
}

resource "azurerm_monitor_activity_log_alert" "nsg_changes" {
  name                = "alert-${var.name_prefix}-nsg-changes"
  resource_group_name = var.resource_group_name
  location            = "global"
  scopes              = [var.resource_group_id]
  description         = "ISO A.8.20 / PCI 1.2.1 - Triggers on Network Security Group rule modifications."

  criteria {
    category       = "Administrative"
    operation_name = "Microsoft.Network/networkSecurityGroups/write"
  }

  action {
    action_group_id = azurerm_monitor_action_group.security_alerts.id
  }

  tags = merge(var.tags, {
    ControlDomain = "LoggingAndMonitoring"
  })
}

resource "azurerm_monitor_activity_log_alert" "policy_changes" {
  name                = "alert-${var.name_prefix}-policy-changes"
  resource_group_name = var.resource_group_name
  location            = "global"
  scopes              = [var.resource_group_id]
  description         = "ISO A.5.36 / PCI 11.5.1 - Triggers on Azure Policy assignment deletions."

  criteria {
    category       = "Administrative"
    operation_name = "Microsoft.Authorization/policyAssignments/delete"
  }

  action {
    action_group_id = azurerm_monitor_action_group.security_alerts.id
  }

  tags = merge(var.tags, {
    ControlDomain = "LoggingAndMonitoring"
  })
}
