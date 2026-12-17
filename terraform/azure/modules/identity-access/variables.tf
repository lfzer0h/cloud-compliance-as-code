variable "name_prefix" {
  type        = string
  description = "Naming prefix for Azure IAM and governance lock resources."
}

variable "resource_group_name" {
  type        = string
  description = "Name of the compliance Resource Group."
}

variable "resource_group_id" {
  type        = string
  description = "Resource ID of the compliance Resource Group."
}

variable "location" {
  type        = string
  description = "Azure region for the User-Assigned Managed Identity."
}

variable "key_vault_id" {
  type        = string
  description = "Resource ID of the compliance Key Vault for scoped Crypto User RBAC binding."
}

variable "auditor_principal_ids" {
  type        = list(string)
  description = "Optional list of Entra ID object IDs assigned the custom Security Auditor role."
  default     = []
}

variable "operator_principal_ids" {
  type        = list(string)
  description = "Optional list of Entra ID object IDs assigned the custom Compliance Remediation Operator role."
  default     = []
}

variable "enable_delete_lock" {
  type        = bool
  description = "Apply a CanNotDelete management lock on the compliance Resource Group."
  default     = true
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
