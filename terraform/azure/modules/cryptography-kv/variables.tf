variable "name_prefix" {
  type        = string
  description = "Naming prefix for Key Vault resources."
}

variable "clean_prefix" {
  type        = string
  description = "Lowercase alphanumeric project prefix used to satisfy Azure Key Vault 24-character limit."
}

variable "unique_suffix" {
  type        = string
  description = "Deterministic 6-character suffix for global Key Vault name uniqueness."
}

variable "resource_group_name" {
  type        = string
  description = "Target Azure Resource Group name."
}

variable "location" {
  type        = string
  description = "Azure region for the Key Vault."
}

variable "tenant_id" {
  type        = string
  description = "Microsoft Entra ID Tenant ID."
}

variable "deployer_object_id" {
  type        = string
  description = "Object ID of the current Terraform deployer principal for Key Vault RBAC bootstrapping."
}

variable "sku_name" {
  type        = string
  description = "Azure Key Vault SKU ('standard' or 'premium' for HSM-backed RSA-HSM keys)."
  default     = "premium"

  validation {
    condition     = contains(["standard", "premium"], var.sku_name)
    error_message = "sku_name must be 'standard' or 'premium'."
  }
}

variable "soft_delete_retention_days" {
  type        = number
  description = "Soft delete retention period in days (7-90)."
  default     = 90

  validation {
    condition     = var.soft_delete_retention_days >= 7 && var.soft_delete_retention_days <= 90
    error_message = "soft_delete_retention_days must be between 7 and 90."
  }
}

variable "public_network_access_enabled" {
  type        = bool
  description = "Allow public network access to Key Vault (false enforces Private Endpoint access)."
  default     = false
}

variable "allowed_ip_ranges" {
  type        = list(string)
  description = "Optional CIDR ranges allowed in Key Vault network ACLs when public access is enabled."
  default     = []
}

variable "assign_deployer_crypto_officer_role" {
  type        = bool
  description = "Assign Key Vault Crypto Officer RBAC role to the Terraform caller."
  default     = true
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
