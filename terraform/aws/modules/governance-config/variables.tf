variable "name_prefix" {
  type        = string
  description = "Naming prefix applied to AWS Config and governance resources."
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
  description = "AWS region for Security Hub standard ARNs and Config bucket naming."
}

variable "kms_key_arn" {
  type        = string
  description = "ARN of the central KMS CMK used to encrypt AWS Config snapshots."
}

variable "log_retention_days" {
  type        = number
  description = "Retention period in days for AWS Config snapshot S3 objects."
  default     = 365
}

variable "create_config_recorder" {
  type        = bool
  description = "Create the AWS Config recorder, IAM role, S3 bucket, and delivery channel."
  default     = true
}

variable "enable_security_hub" {
  type        = bool
  description = "Enable AWS Security Hub in the current account and region."
  default     = true
}

variable "enable_cis_standard" {
  type        = bool
  description = "Subscribe to CIS AWS Foundations Benchmark v1.4.0 in Security Hub."
  default     = true
}

variable "enable_aws_fsbp_standard" {
  type        = bool
  description = "Subscribe to AWS Foundational Security Best Practices v1.0.0 in Security Hub."
  default     = true
}

variable "enable_pci_dss_standard" {
  type        = bool
  description = "Subscribe to the PCI DSS standard in Security Hub."
  default     = true
}

variable "pci_dss_standard_arn_version" {
  type        = string
  description = "Version segment of the AWS Security Hub PCI DSS standard ARN (e.g., 3.2.1; verify regional availability before apply)."
  default     = "3.2.1"
}

variable "enable_s3_account_public_access_block" {
  type        = bool
  description = "Enforce S3 Public Access Block across the entire AWS account as a preventive guardrail."
  default     = true
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
