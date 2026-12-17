# ------------------------------------------------------------------------------
# Custom Least-Privilege RBAC Role: Cloud Security Auditor (Read-Only, Zero Data Plane)
# ------------------------------------------------------------------------------
resource "azurerm_role_definition" "security_auditor" {
  name        = "${var.name_prefix}-security-auditor"
  scope       = var.resource_group_id
  description = "ISO A.5.15 / PCI 7.2.2 - Read-only security and compliance auditor with zero Key Vault or Storage data-plane access."

  permissions {
    actions = [
      "Microsoft.Authorization/*/read",
      "Microsoft.Insights/alertRules/read",
      "Microsoft.Insights/diagnosticSettings/read",
      "Microsoft.KeyVault/vaults/read",
      "Microsoft.Network/networkSecurityGroups/read",
      "Microsoft.Network/virtualNetworks/read",
      "Microsoft.Network/privateEndpoints/read",
      "Microsoft.OperationalInsights/workspaces/read",
      "Microsoft.PolicyInsights/*/read",
      "Microsoft.Resources/subscriptions/resourceGroups/read",
      "Microsoft.Security/*/read",
      "Microsoft.Storage/storageAccounts/read"
    ]
    not_actions      = []
    data_actions     = []
    not_data_actions = []
  }

  assignable_scopes = [
    var.resource_group_id
  ]
}

# ------------------------------------------------------------------------------
# Custom Least-Privilege RBAC Role: Compliance Remediation Operator
# ------------------------------------------------------------------------------
resource "azurerm_role_definition" "compliance_operator" {
  name        = "${var.name_prefix}-compliance-operator"
  scope       = var.resource_group_id
  description = "ISO A.8.2 / PCI 7.2.5 - Scoped compliance remediation operator prohibited from RBAC escalation and destructive Key Vault deletion."

  permissions {
    actions = [
      "Microsoft.Insights/diagnosticSettings/*",
      "Microsoft.Network/networkSecurityGroups/read",
      "Microsoft.Network/networkSecurityGroups/securityRules/write",
      "Microsoft.Network/networkSecurityGroups/securityRules/read",
      "Microsoft.PolicyInsights/remediations/*",
      "Microsoft.Resources/subscriptions/resourceGroups/read",
      "Microsoft.Security/*/read"
    ]
    not_actions = [
      "Microsoft.Authorization/roleAssignments/*",
      "Microsoft.Authorization/roleDefinitions/*",
      "Microsoft.KeyVault/vaults/delete",
      "Microsoft.Resources/subscriptions/resourceGroups/delete"
    ]
    data_actions     = []
    not_data_actions = []
  }

  assignable_scopes = [
    var.resource_group_id
  ]
}

# Optional role assignments for provided Entra ID principals
resource "azurerm_role_assignment" "auditors" {
  for_each           = toset(var.auditor_principal_ids)
  scope              = var.resource_group_id
  role_definition_id = azurerm_role_definition.security_auditor.role_definition_resource_id
  principal_id       = each.value
}

resource "azurerm_role_assignment" "operators" {
  for_each           = toset(var.operator_principal_ids)
  scope              = var.resource_group_id
  role_definition_id = azurerm_role_definition.compliance_operator.role_definition_resource_id
  principal_id       = each.value
}

# ------------------------------------------------------------------------------
# Passwordless Workload Identity (Eliminates Static Service Principal Secrets)
# ------------------------------------------------------------------------------
resource "azurerm_user_assigned_identity" "compliance_workload" {
  name                = "id-${var.name_prefix}-workload"
  resource_group_name = var.resource_group_name
  location            = var.location

  tags = merge(var.tags, {
    ControlDomain = "IdentityAndAccess"
  })
}

# Least-privilege cryptographic usage role (Encrypt/Decrypt/Wrap only — cannot manage/delete keys)
resource "azurerm_role_assignment" "workload_kv_crypto_user" {
  scope                = var.key_vault_id
  role_definition_name = "Key Vault Crypto User"
  principal_id         = azurerm_user_assigned_identity.compliance_workload.principal_id
}

# ------------------------------------------------------------------------------
# Resource Guardrail: CanNotDelete Management Lock on Compliance Resource Group
# ------------------------------------------------------------------------------
resource "azurerm_management_lock" "compliance_rg" {
  count      = var.enable_delete_lock ? 1 : 0
  name       = "lock-${var.name_prefix}-no-delete"
  scope      = var.resource_group_id
  lock_level = "CanNotDelete"
  notes      = "Protects compliance baseline resources (Key Vault, Audit Logs, Policies) against accidental or unauthorized deletion."
}
