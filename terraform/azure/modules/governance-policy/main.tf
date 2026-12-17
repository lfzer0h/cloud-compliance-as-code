# ------------------------------------------------------------------------------
# Custom Azure Policy Definitions (Multi-Framework Common Controls)
# ------------------------------------------------------------------------------
resource "azurerm_policy_definition" "storage_https_only" {
  name         = "${var.name_prefix}-storage-https-only"
  policy_type  = "Custom"
  mode         = "Indexed"
  display_name = "Compliance: Require HTTPS-only traffic on Storage Accounts"
  description  = "ISO A.8.24 / PCI 4.2.1 / NIST PR.DS-02 - Denies Storage Accounts that do not enforce HTTPS-only traffic."

  metadata = jsonencode({
    category             = "CloudCompliance"
    complianceFrameworks = ["ISO27001:2022", "PCIDSS:4.0.1", "NISTCSF:2.0"]
  })

  policy_rule = <<-RULE
    {
      "if": {
        "allOf": [
          {
            "field": "type",
            "equals": "Microsoft.Storage/storageAccounts"
          },
          {
            "field": "Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly",
            "notEquals": "true"
          }
        ]
      },
      "then": {
        "effect": "deny"
      }
    }
  RULE
}

resource "azurerm_policy_definition" "storage_min_tls12" {
  name         = "${var.name_prefix}-storage-min-tls12"
  policy_type  = "Custom"
  mode         = "Indexed"
  display_name = "Compliance: Require TLS 1.2 minimum on Storage Accounts"
  description  = "ISO A.8.24 / PCI 4.2.1 / NIST PR.DS-02 - Denies Storage Accounts permitting TLS versions below 1.2."

  metadata = jsonencode({
    category             = "CloudCompliance"
    complianceFrameworks = ["ISO27001:2022", "PCIDSS:4.0.1", "NISTCSF:2.0"]
  })

  policy_rule = <<-RULE
    {
      "if": {
        "allOf": [
          {
            "field": "type",
            "equals": "Microsoft.Storage/storageAccounts"
          },
          {
            "field": "Microsoft.Storage/storageAccounts/minimumTlsVersion",
            "notEquals": "TLS1_2"
          }
        ]
      },
      "then": {
        "effect": "deny"
      }
    }
  RULE
}

resource "azurerm_policy_definition" "kv_purge_protection" {
  name         = "${var.name_prefix}-kv-purge-protection"
  policy_type  = "Custom"
  mode         = "Indexed"
  display_name = "Compliance: Require Purge Protection on Azure Key Vaults"
  description  = "ISO A.8.24 / PCI 3.6.1.2 / NIST PR.DS-11 - Denies Key Vaults without purge protection enabled."

  metadata = jsonencode({
    category             = "CloudCompliance"
    complianceFrameworks = ["ISO27001:2022", "PCIDSS:4.0.1", "NISTCSF:2.0"]
  })

  policy_rule = <<-RULE
    {
      "if": {
        "allOf": [
          {
            "field": "type",
            "equals": "Microsoft.KeyVault/vaults"
          },
          {
            "field": "Microsoft.KeyVault/vaults/enablePurgeProtection",
            "notEquals": "true"
          }
        ]
      },
      "then": {
        "effect": "deny"
      }
    }
  RULE
}

resource "azurerm_policy_definition" "require_compliance_tag" {
  name         = "${var.name_prefix}-require-compliance-tag"
  policy_type  = "Custom"
  mode         = "Indexed"
  display_name = "Compliance: Audit resources missing mandatory governance tag"
  description  = "ISO A.5.9 / PCI 12.5.1 / NIST ID.AM-01 - Audits resources lacking required classification and ownership tags."

  metadata = jsonencode({
    category             = "CloudCompliance"
    complianceFrameworks = ["ISO27001:2022", "PCIDSS:4.0.1", "NISTCSF:2.0"]
  })

  parameters = jsonencode({
    tagName = {
      type = "String"
      metadata = {
        displayName = "Tag Name"
        description = "Name of the mandatory compliance tag."
      }
    }
  })

  policy_rule = <<-RULE
    {
      "if": {
        "field": "[concat('tags[', parameters('tagName'), ']')]",
        "exists": "false"
      },
      "then": {
        "effect": "audit"
      }
    }
  RULE
}

# ------------------------------------------------------------------------------
# Multi-Framework Policy Initiative & Resource Group Assignment
# ------------------------------------------------------------------------------
resource "azurerm_policy_set_definition" "compliance_baseline" {
  name         = "${var.name_prefix}-common-controls-initiative"
  policy_type  = "Custom"
  display_name = "Multi-Framework Cloud Compliance Baseline (ISO 27001 / PCI DSS 4.0.1 / NIST CSF 2.0)"
  description  = "Common Controls policy initiative enforcing cryptography, TLS 1.2+, and governance tagging."

  metadata = jsonencode({
    category             = "CloudCompliance"
    complianceFrameworks = ["ISO27001:2022", "PCIDSS:4.0.1", "NISTCSF:2.0"]
  })

  policy_definition_reference {
    policy_definition_id = azurerm_policy_definition.storage_https_only.id
    reference_id         = "RequireStorageHttpsOnly"
  }

  policy_definition_reference {
    policy_definition_id = azurerm_policy_definition.storage_min_tls12.id
    reference_id         = "RequireStorageMinTls12"
  }

  policy_definition_reference {
    policy_definition_id = azurerm_policy_definition.kv_purge_protection.id
    reference_id         = "RequireKeyVaultPurgeProtection"
  }

  dynamic "policy_definition_reference" {
    for_each = toset(var.required_tag_names)
    content {
      policy_definition_id = azurerm_policy_definition.require_compliance_tag.id
      reference_id         = "AuditTag_${policy_definition_reference.value}"
      parameter_values = jsonencode({
        tagName = {
          value = policy_definition_reference.value
        }
      })
    }
  }
}

resource "azurerm_resource_group_policy_assignment" "compliance_baseline" {
  name                 = "pa-${substr(var.name_prefix, 0, 14)}-comp"
  resource_group_id    = var.resource_group_id
  policy_definition_id = azurerm_policy_set_definition.compliance_baseline.id
  display_name         = "Multi-Framework Cloud Compliance Baseline"
  description          = "Enforces ISO 27001:2022, PCI DSS v4.0.1, and NIST CSF 2.0 common controls on the compliance Resource Group."
  enforce              = var.policy_enforcement_mode
  location             = var.location
}

# ------------------------------------------------------------------------------
# Optional Subscription-Level Microsoft Defender for Cloud Integration
# ------------------------------------------------------------------------------
resource "azurerm_security_center_contact" "soc" {
  count               = var.enable_defender_for_cloud && var.security_contact_email != null ? 1 : 0
  name                = "default1"
  email               = var.security_contact_email
  alert_notifications = true
  alerts_to_admins    = true
}

resource "azurerm_security_center_subscription_pricing" "key_vaults" {
  count         = var.enable_defender_for_cloud ? 1 : 0
  tier          = "Standard"
  resource_type = "KeyVaults"
}

resource "azurerm_security_center_subscription_pricing" "storage" {
  count         = var.enable_defender_for_cloud ? 1 : 0
  tier          = "Standard"
  resource_type = "StorageAccounts"
}
