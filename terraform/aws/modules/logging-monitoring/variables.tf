variable "name_prefix" {
  type        = string
  description = "Naming prefix applied to logging and monitoring resources."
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

variable "aws_region" {
  type        = string
  description = "AWS region for regional log buckets and CloudTrail ARN conditions."
}

variable "kms_key_arn" {
  type        = string
  description = "ARN of the central KMS CMK used to encrypt S3 buckets, CloudTrail, CloudWatch Logs, and SNS."
}

variable "log_retention_days" {
  type        = number
  description = "Retention period in days for audit logs (>= 365 days for PCI DSS v4.0.1 Req. 10.5.1)."
  default     = 365

  validation {
    condition     = var.log_retention_days >= 365
    error_message = "log_retention_days must be at least 365 days to meet PCI DSS v4.0.1 Req. 10.5.1."
  }
}

variable "alert_email" {
  type        = string
  description = "Optional email endpoint for SNS security alerts."
  default     = null
}

variable "enable_guardduty" {
  type        = bool
  description = "Enable Amazon GuardDuty detector with S3 and EBS malware protection features."
  default     = true
}

variable "enable_audit_log_object_lock" {
  type        = bool
  description = "Enable S3 Object Lock (WORM immutability) on the audit log archive bucket."
  default     = true
}

variable "audit_log_object_lock_mode" {
  type        = string
  description = "S3 Object Lock retention mode ('GOVERNANCE' recommended for controlled operations, 'COMPLIANCE' for strict non-overridable WORM)."
  default     = "GOVERNANCE"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.audit_log_object_lock_mode)
    error_message = "audit_log_object_lock_mode must be 'GOVERNANCE' or 'COMPLIANCE'."
  }
}

variable "enable_inspector" {
  type        = bool
  description = "Enable Amazon Inspector v2 continuous vulnerability scanning for EC2, ECR, and Lambda."
  default     = true
}

variable "inspector_resource_types" {
  type        = list(string)
  description = "Resource types scanned by Amazon Inspector v2."
  default     = ["EC2", "ECR", "LAMBDA"]
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
