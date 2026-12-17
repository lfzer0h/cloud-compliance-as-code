variable "name_prefix" {
  type        = string
  description = "Naming prefix for Azure logging and monitoring resources."
}

variable "clean_prefix" {
  type        = string
  description = "Lowercase alphanumeric project prefix for Storage Account naming."
}

variable "unique_suffix" {
  type        = string
  description = "Deterministic 6-character suffix for global Storage Account uniqueness."
}

variable "resource_group_name" {
  type        = string
  description = "Target Azure Resource Group name."
}

variable "resource_group_id" {
  type        = string
  description = "Resource ID of the Resource Group monitored by Activity Log alerts."
}

variable "location" {
  type        = string
  description = "Azure region for Log Analytics Workspace and audit Storage Account."
}

variable "key_vault_id" {
  type        = string
  description = "Resource ID of the compliance Key Vault for diagnostic log streaming."
}

variable "log_retention_days" {
  type        = number
  description = "Retention period in days for Log Analytics Workspace (365-730)."
  default     = 365

  validation {
    condition     = var.log_retention_days >= 365 && var.log_retention_days <= 730
    error_message = "log_retention_days must be between 365 and 730 days."
  }
}

variable "alert_email_address" {
  type        = string
  description = "Optional SOC email address for Azure Monitor Action Group notifications."
  default     = null
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
