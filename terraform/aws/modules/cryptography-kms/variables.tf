variable "name_prefix" {
  type        = string
  description = "Naming prefix applied to the KMS key and alias."
}

variable "account_id" {
  type        = string
  description = "AWS Account ID used to scope KMS key policy conditions."

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account identifier."
  }
}

variable "partition" {
  type        = string
  description = "AWS partition (aws, aws-cn, or aws-us-gov)."
  default     = "aws"
}

variable "aws_region" {
  type        = string
  description = "AWS region for scoping regional service principals such as CloudWatch Logs."
}

variable "deletion_window_in_days" {
  type        = number
  description = "Waiting period in days before key deletion is executed (7-30)."
  default     = 30

  validation {
    condition     = var.deletion_window_in_days >= 7 && var.deletion_window_in_days <= 30
    error_message = "deletion_window_in_days must be between 7 and 30."
  }
}

variable "rotation_period_in_days" {
  type        = number
  description = "Automated key rotation period in days (90-365)."
  default     = 365

  validation {
    condition     = var.rotation_period_in_days >= 90 && var.rotation_period_in_days <= 365
    error_message = "rotation_period_in_days must be between 90 and 365."
  }
}

variable "key_admin_arns" {
  type        = list(string)
  description = "Optional list of IAM principal ARNs granted administrative KMS key management actions."
  default     = []
}

variable "enable_ebs_default_encryption" {
  type        = bool
  description = "Enforce regional EBS encryption by default using the compliance KMS CMK."
  default     = true
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
