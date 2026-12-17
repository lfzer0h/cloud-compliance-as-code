variable "name_prefix" {
  type        = string
  description = "Naming prefix applied to IAM resources."
}

variable "account_id" {
  type        = string
  description = "12-digit AWS account ID."
}

variable "partition" {
  type        = string
  description = "AWS partition (aws, aws-cn, aws-us-gov)."
  default     = "aws"
}

variable "minimum_password_length" {
  type        = number
  description = "Minimum IAM password length (PCI DSS v4.0.1 Req. 8.3.6 requires >= 12)."
  default     = 14

  validation {
    condition     = var.minimum_password_length >= 12 && var.minimum_password_length <= 128
    error_message = "minimum_password_length must be between 12 and 128."
  }
}

variable "max_password_age" {
  type        = number
  description = "Maximum IAM password age in days (<= 90)."
  default     = 90

  validation {
    condition     = var.max_password_age >= 1 && var.max_password_age <= 90
    error_message = "max_password_age must be between 1 and 90."
  }
}

variable "password_reuse_prevention" {
  type        = number
  description = "Number of historical passwords disallowed from reuse (4-24)."
  default     = 24

  validation {
    condition     = var.password_reuse_prevention >= 4 && var.password_reuse_prevention <= 24
    error_message = "password_reuse_prevention must be between 4 and 24."
  }
}

variable "trusted_auditor_principal_arns" {
  type        = list(string)
  description = "Explicit IAM principal ARNs permitted to assume the Security Auditor role (requires MFA). Empty list skips role creation."
  default     = []
}

variable "trusted_breakglass_principal_arns" {
  type        = list(string)
  description = "Explicit IAM principal ARNs permitted to assume the Break-Glass Incident Responder role (requires MFA). Empty list skips role creation."
  default     = []
}

variable "enable_access_analyzer" {
  type        = bool
  description = "Enable account-level IAM Access Analyzer."
  default     = true
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
