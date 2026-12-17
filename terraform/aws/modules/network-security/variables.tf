variable "name_prefix" {
  type        = string
  description = "Naming prefix applied to VPC and network security resources."
}

variable "account_id" {
  type        = string
  description = "12-digit AWS account ID used to scope VPC Endpoint and Flow Log trust policies."
}

variable "aws_region" {
  type        = string
  description = "AWS region for the S3 VPC Gateway Endpoint service name."
}

variable "kms_key_arn" {
  type        = string
  description = "ARN of the central KMS CMK used to encrypt VPC Flow Logs."
}

variable "log_retention_days" {
  type        = number
  description = "CloudWatch Logs retention in days for VPC Flow Logs (>= 365)."
  default     = 365
}

variable "vpc_cidr" {
  type        = string
  description = "Primary IPv4 CIDR block for the VPC."
}

variable "availability_zones" {
  type        = list(string)
  description = "Availability Zones across which subnets are distributed."
}

variable "public_subnet_cidrs" {
  type        = list(string)
  description = "CIDR blocks for public ingress subnets."
}

variable "private_subnet_cidrs" {
  type        = list(string)
  description = "CIDR blocks for private application subnets."
}

variable "cde_subnet_cidrs" {
  type        = list(string)
  description = "CIDR blocks for isolated CDE / sensitive subnets (no internet route)."
}

variable "allowed_https_cidrs" {
  type        = list(string)
  description = "Authorized source CIDRs allowed to reach TCP 443 on the hardened application security group."

  validation {
    condition     = !contains(var.allowed_https_cidrs, "0.0.0.0/0")
    error_message = "allowed_https_cidrs should not include 0.0.0.0/0 directly on internal application security groups; front public workloads with a WAF-protected ALB."
  }
}

variable "enable_nat_gateway" {
  type        = bool
  description = "Enable NAT Gateway for private application subnets (CDE subnets always remain isolated)."
  default     = false
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
