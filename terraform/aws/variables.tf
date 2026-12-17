variable "project_name" {
  type        = string
  description = "Short alphanumeric identifier used as a naming prefix across all AWS compliance resources."
  default     = "cloud-compliance"

  validation {
    condition     = can(regex("^[a-z0-9-]{3,24}$", var.project_name))
    error_message = "project_name must be 3-24 characters of lowercase letters, numbers, and hyphens."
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

variable "aws_region" {
  type        = string
  description = "Primary AWS region where regional compliance controls are deployed."
  default     = "us-east-1"

  validation {
    condition     = can(regex("^[a-z]{2}-[a-z-]+-[0-9]$", var.aws_region))
    error_message = "aws_region must be a valid AWS region identifier (e.g., us-east-1)."
  }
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
  description = "Optional custom tags merged with the mandatory compliance tags."
  default     = {}
}

# ------------------------------------------------------------------------------
# Cryptography (KMS) Variables
# ------------------------------------------------------------------------------
variable "kms_deletion_window_in_days" {
  type        = number
  description = "Waiting period in days before a scheduled KMS key deletion completes (7-30 days)."
  default     = 30

  validation {
    condition     = var.kms_deletion_window_in_days >= 7 && var.kms_deletion_window_in_days <= 30
    error_message = "kms_deletion_window_in_days must be between 7 and 30."
  }
}

variable "kms_rotation_period_in_days" {
  type        = number
  description = "Automatic KMS symmetric key rotation interval in days (90-365)."
  default     = 365

  validation {
    condition     = var.kms_rotation_period_in_days >= 90 && var.kms_rotation_period_in_days <= 365
    error_message = "kms_rotation_period_in_days must be between 90 and 365 days."
  }
}

variable "kms_key_admin_arns" {
  type        = list(string)
  description = "Optional list of IAM role/user ARNs granted explicit KMS key administration permissions (separate from service usage)."
  default     = []
}

variable "enable_ebs_default_encryption" {
  type        = bool
  description = "Enforce regional EBS volume encryption by default using the central KMS CMK."
  default     = true
}

# ------------------------------------------------------------------------------
# Logging & Monitoring Variables
# ------------------------------------------------------------------------------
variable "log_retention_days" {
  type        = number
  description = "Retention period in days for audit logs (PCI DSS v4.0.1 Req. 10.5.1 requires at least 365 days)."
  default     = 365

  validation {
    condition     = contains([365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be a valid CloudWatch Logs retention value >= 365 days."
  }
}

variable "alert_email" {
  type        = string
  description = "Optional email address subscribed to the encrypted SNS security alerts topic."
  default     = null

  validation {
    condition     = var.alert_email == null ? true : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be null or a valid email address."
  }
}

variable "enable_guardduty" {
  type        = bool
  description = "Enable Amazon GuardDuty detector in this account/region. Set false if centrally managed by AWS Organizations."
  default     = true
}

variable "enable_audit_log_object_lock" {
  type        = bool
  description = "Enable S3 Object Lock (WORM immutability) on the CloudTrail audit log archive bucket."
  default     = true
}

variable "audit_log_object_lock_mode" {
  type        = string
  description = "S3 Object Lock mode ('GOVERNANCE' or 'COMPLIANCE'). Default 'GOVERNANCE' protects logs while allowing break-glass governance permissions."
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
  description = "AWS resource types scanned by Amazon Inspector v2."
  default     = ["EC2", "ECR", "LAMBDA"]
}

# ------------------------------------------------------------------------------
# Governance & Config Variables
# ------------------------------------------------------------------------------
variable "create_config_recorder" {
  type        = bool
  description = "Create AWS Config recorder and delivery channel. Set false if a recorder already exists in this region (e.g., Control Tower)."
  default     = true
}

variable "enable_security_hub" {
  type        = bool
  description = "Enable AWS Security Hub in this account/region."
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
  description = "Security Hub PCI DSS standard version segment (verify supported versions in your region with 'aws securityhub describe-standards')."
  default     = "3.2.1"
}

variable "enable_s3_account_public_access_block" {
  type        = bool
  description = "Enforce S3 Public Access Block across the entire AWS account."
  default     = true
}

# ------------------------------------------------------------------------------
# Identity & Access Variables
# ------------------------------------------------------------------------------
variable "minimum_password_length" {
  type        = number
  description = "Minimum IAM password length (PCI DSS v4.0.1 Req. 8.3.6 mandates >= 12; hardened default is 14)."
  default     = 14

  validation {
    condition     = var.minimum_password_length >= 12 && var.minimum_password_length <= 128
    error_message = "minimum_password_length must be between 12 and 128 characters."
  }
}

variable "max_password_age" {
  type        = number
  description = "Maximum IAM password age in days (PCI DSS Req. 8.3.9 requires <= 90 days when passwords are the sole factor)."
  default     = 90

  validation {
    condition     = var.max_password_age >= 1 && var.max_password_age <= 90
    error_message = "max_password_age must be between 1 and 90 days."
  }
}

variable "password_reuse_prevention" {
  type        = number
  description = "Number of previous IAM passwords prevented from reuse (PCI DSS Req. 8.3.7 requires >= 4; CIS recommends 24)."
  default     = 24

  validation {
    condition     = var.password_reuse_prevention >= 4 && var.password_reuse_prevention <= 24
    error_message = "password_reuse_prevention must be between 4 and 24."
  }
}

variable "trusted_auditor_principal_arns" {
  type        = list(string)
  description = "List of trusted IAM principal ARNs permitted to assume the MFA-enforced Security Auditor role."
  default     = []
}

variable "trusted_breakglass_principal_arns" {
  type        = list(string)
  description = "List of trusted IAM principal ARNs permitted to assume the MFA-enforced Break-Glass Incident Responder role."
  default     = []
}

variable "enable_access_analyzer" {
  type        = bool
  description = "Enable account-level IAM Access Analyzer to detect unintended external resource exposure."
  default     = true
}

# ------------------------------------------------------------------------------
# Network Security Variables
# ------------------------------------------------------------------------------
variable "vpc_cidr" {
  type        = string
  description = "Primary IPv4 CIDR block for the segmented compliance VPC."
  default     = "10.20.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a valid IPv4 CIDR block."
  }
}

variable "availability_zones" {
  type        = list(string)
  description = "List of at least two Availability Zones for multi-AZ resilience."
  default     = ["us-east-1a", "us-east-1b"]

  validation {
    condition     = length(var.availability_zones) >= 2
    error_message = "Provide at least 2 availability_zones for high availability."
  }
}

variable "public_subnet_cidrs" {
  type        = list(string)
  description = "CIDR blocks for public ingress subnets (aligned 1:1 with availability_zones)."
  default     = ["10.20.1.0/24", "10.20.2.0/24"]
}

variable "private_subnet_cidrs" {
  type        = list(string)
  description = "CIDR blocks for private application subnets (aligned 1:1 with availability_zones)."
  default     = ["10.20.11.0/24", "10.20.12.0/24"]
}

variable "cde_subnet_cidrs" {
  type        = list(string)
  description = "CIDR blocks for isolated Cardholder Data Environment (CDE) / sensitive data subnets with no internet route."
  default     = ["10.20.21.0/24", "10.20.22.0/24"]
}

variable "allowed_https_cidrs" {
  type        = list(string)
  description = "Authorized source CIDR blocks permitted to reach the application security group on TCP 443. Defaults to VPC-internal only."
  default     = ["10.20.0.0/16"]
}

variable "enable_nat_gateway" {
  type        = bool
  description = "Provision a NAT Gateway for private application subnets (CDE subnets remain strictly isolated). Disabled by default to avoid sandbox NAT charges."
  default     = false
}
