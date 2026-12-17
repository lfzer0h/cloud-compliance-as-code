variable "name_prefix" {
  type        = string
  description = "Naming prefix for Azure Policy definitions and assignments."
}

variable "resource_group_id" {
  type        = string
  description = "Target Azure Resource Group ID where the compliance initiative is assigned."
}

variable "location" {
  type        = string
  description = "Azure region associated with the Policy assignment."
}

variable "required_tag_names" {
  type        = list(string)
  description = "Mandatory tag keys audited by the compliance policy initiative."
  default     = ["Environment", "DataClassification", "ComplianceFrameworks"]
}

variable "policy_enforcement_mode" {
  type        = bool
  description = "Enforce policy Deny effects (true) or evaluate in audit-only DoNotEnforce mode (false)."
  default     = true
}

variable "enable_defender_for_cloud" {
  type        = bool
  description = "Enable Microsoft Defender for Cloud Standard plans for KeyVaults and StorageAccounts (subscription-scoped)."
  default     = false
}

variable "security_contact_email" {
  type        = string
  description = "Optional security contact email for Microsoft Defender for Cloud alerts."
  default     = null
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
