variable "project_name" {
  type        = string
  description = "Short alphanumeric project identifier used for Azure resource naming."
  default     = "cloudcomp"

  validation {
    condition     = can(regex("^[a-z0-9-]{3,14}$", var.project_name))
    error_message = "project_name must be 3-14 characters of lowercase letters, numbers, and hyphens (Azure naming limits)."
  }
}

variable "environment" {
  type        = string
  description = "Deployment environment name (dev, staging, or prod)."
  default     = "prod"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "location" {
  type        = string
  description = "Primary Azure region for deploying compliance baseline resources."
  default     = "eastus2"
}

variable "owner" {
  type        = string
  description = "Team or owner responsible for the compliance baseline."
  default     = "cloud-security"
}

variable "cost_center" {
  type        = string
  description = "Cost allocation code for FinOps and audit traceability."
  default     = "SEC-001"
}

variable "data_classification" {
  type        = string
  description = "Data sensitivity classification applied via tags."
  default     = "Confidential-CDE"

  validation {
    condition     = contains(["Public", "Internal", "Confidential", "Confidential-CDE", "Restricted"], var.data_classification)
    error_message = "data_classification must be one of: Public, Internal, Confidential, Confidential-CDE, Restricted."
  }
}

variable "additional_tags" {
  type        = map(string)
  description = "Optional custom tags merged with mandatory compliance tags."
  default     = {}
}

# ------------------------------------------------------------------------------
# Cryptography (Key Vault) Variables
# ------------------------------------------------------------------------------
variable "key_vault_sku_name" {
  type        = string
  description = "Azure Key Vault SKU ('standard' or 'premium' for FIPS HSM-backed RSA-HSM keys)."
  default     = "premium"

  validation {
    condition     = contains(["standard", "premium"], var.key_vault_sku_name)
    error_message = "key_vault_sku_name must be 'standard' or 'premium'."
  }
}

variable "key_vault_soft_delete_retention_days" {
  type        = number
  description = "Key Vault soft-delete retention period in days (7-90; hardened default 90)."
  default     = 90

  validation {
    condition     = var.key_vault_soft_delete_retention_days >= 7 && var.key_vault_soft_delete_retention_days <= 90
    error_message = "key_vault_soft_delete_retention_days must be between 7 and 90."
  }
}

variable "key_vault_public_network_access_enabled" {
  type        = bool
  description = "Allow public network access to Key Vault. Defaults to false (Private Endpoint recommended)."
  default     = false
}

variable "key_vault_allowed_ip_ranges" {
  type        = list(string)
  description = "Optional list of authorized CIDR IP ranges permitted through Key Vault firewall when public access is enabled."
  default     = []
}

variable "assign_deployer_crypto_officer_role" {
  type        = bool
  description = "Assign 'Key Vault Crypto Officer' RBAC role to the current Terraform principal so it can manage the compliance CMK."
  default     = true
}

# ------------------------------------------------------------------------------
# Logging & Monitoring Variables
# ------------------------------------------------------------------------------
variable "log_retention_days" {
  type        = number
  description = "Log Analytics Workspace retention period in days (30-730; default 365 for PCI DSS v4.0.1 Req. 10.5.1)."
  default     = 365

  validation {
    condition     = var.log_retention_days >= 365 && var.log_retention_days <= 730
    error_message = "log_retention_days must be between 365 and 730 days to satisfy PCI DSS v4.0.1 Req. 10.5.1."
  }
}

variable "alert_email_address" {
  type        = string
  description = "Optional email address for Azure Monitor security alerts and Defender security contact."
  default     = null

  validation {
    condition     = var.alert_email_address == null ? true : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email_address))
    error_message = "alert_email_address must be null or a valid email address."
  }
}

# ------------------------------------------------------------------------------
# Governance & Azure Policy Variables
# ------------------------------------------------------------------------------
variable "required_tag_names" {
  type        = list(string)
  description = "List of mandatory compliance tag keys audited/enforced by Azure Policy."
  default     = ["Environment", "DataClassification", "ComplianceFrameworks"]
}

variable "policy_enforcement_mode" {
  type        = bool
  description = "Enable Azure Policy enforcement mode (true = Enforce, false = DoNotEnforce/Audit-only rollout)."
  default     = true
}

variable "enable_defender_for_cloud" {
  type        = bool
  description = "Enable subscription-level Microsoft Defender for Cloud plans (requires Subscription Owner/Security Admin and incurs cost)."
  default     = false
}

# ------------------------------------------------------------------------------
# Identity & Access Variables
# ------------------------------------------------------------------------------
variable "auditor_principal_ids" {
  type        = list(string)
  description = "Optional list of Entra ID user/group/service-principal object IDs assigned the custom Security Auditor role."
  default     = []
}

variable "operator_principal_ids" {
  type        = list(string)
  description = "Optional list of Entra ID object IDs assigned the custom Compliance Remediation Operator role."
  default     = []
}

variable "enable_delete_lock" {
  type        = bool
  description = "Apply a CanNotDelete Azure Management Lock to the compliance Resource Group."
  default     = true
}

# ------------------------------------------------------------------------------
# Network Security Variables
# ------------------------------------------------------------------------------
variable "vnet_address_space" {
  type        = list(string)
  description = "Primary address space for the segmented Azure Virtual Network."
  default     = ["10.30.0.0/16"]
}

variable "app_subnet_prefix" {
  type        = string
  description = "CIDR prefix for the private application tier subnet."
  default     = "10.30.1.0/24"
}

variable "cde_subnet_prefix" {
  type        = string
  description = "CIDR prefix for the isolated CDE / sensitive workload subnet."
  default     = "10.30.2.0/24"
}

variable "private_endpoint_subnet_cidr" {
  type        = string
  description = "CIDR prefix for the dedicated Private Endpoints subnet."
  default     = "10.30.3.0/24"
}

variable "allowed_https_source_prefix" {
  type        = string
  description = "Authorized source CIDR/service tag allowed to reach TCP 443 on the application NSG (never use '*' or 'Internet' for internal tiers)."
  default     = "10.30.0.0/16"
}

variable "enable_vnet_flow_logs" {
  type        = bool
  description = "Enable Azure Virtual Network Flow Logs with Traffic Analytics (requires regional Network Watcher in NetworkWatcherRG)."
  default     = false
}

variable "network_watcher_name" {
  type        = string
  description = "Optional custom Network Watcher name. Defaults to NetworkWatcher_<location> when null."
  default     = null
}

variable "network_watcher_resource_group_name" {
  type        = string
  description = "Resource Group containing the regional Azure Network Watcher."
  default     = "NetworkWatcherRG"
}

variable "flow_log_retention_days" {
  type        = number
  description = "Retention period in days for Azure VNet Flow Logs (1-365; default 365)."
  default     = 365

  validation {
    condition     = var.flow_log_retention_days >= 1 && var.flow_log_retention_days <= 365
    error_message = "flow_log_retention_days must be between 1 and 365."
  }
}
