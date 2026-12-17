data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  name_prefix = "${var.project_name}-${var.environment}"

  common_tags = merge(
    {
      Project              = var.project_name
      Environment          = var.environment
      Owner                = var.owner
      CostCenter           = var.cost_center
      DataClassification   = var.data_classification
      ComplianceFrameworks = "ISO27001:2022|PCIDSS:4.0.1|NISTCSF:2.0"
      ManagedBy            = "Terraform"
      Repository           = "cloud-compliance-as-code"
    },
    var.additional_tags
  )
}

# ------------------------------------------------------------------------------
# Domain 1: Cryptography & Key Management
# ------------------------------------------------------------------------------
module "cryptography_kms" {
  source = "./modules/cryptography-kms"

  name_prefix                   = local.name_prefix
  account_id                    = data.aws_caller_identity.current.account_id
  partition                     = data.aws_partition.current.partition
  aws_region                    = data.aws_region.current.name
  deletion_window_in_days       = var.kms_deletion_window_in_days
  rotation_period_in_days       = var.kms_rotation_period_in_days
  key_admin_arns                = var.kms_key_admin_arns
  enable_ebs_default_encryption = var.enable_ebs_default_encryption
  tags                          = local.common_tags
}

# ------------------------------------------------------------------------------
# Domain 2: Logging, Monitoring & Threat Detection
# ------------------------------------------------------------------------------
module "logging_monitoring" {
  source = "./modules/logging-monitoring"

  name_prefix                  = local.name_prefix
  account_id                   = data.aws_caller_identity.current.account_id
  partition                    = data.aws_partition.current.partition
  aws_region                   = data.aws_region.current.name
  kms_key_arn                  = module.cryptography_kms.kms_key_arn
  log_retention_days           = var.log_retention_days
  alert_email                  = var.alert_email
  enable_guardduty             = var.enable_guardduty
  enable_audit_log_object_lock = var.enable_audit_log_object_lock
  audit_log_object_lock_mode   = var.audit_log_object_lock_mode
  enable_inspector             = var.enable_inspector
  inspector_resource_types     = var.inspector_resource_types
  tags                         = local.common_tags
}

# ------------------------------------------------------------------------------
# Domain 3: Governance & Continuous Compliance
# ------------------------------------------------------------------------------
module "governance_config" {
  source = "./modules/governance-config"

  name_prefix                           = local.name_prefix
  account_id                            = data.aws_caller_identity.current.account_id
  partition                             = data.aws_partition.current.partition
  aws_region                            = data.aws_region.current.name
  kms_key_arn                           = module.cryptography_kms.kms_key_arn
  log_retention_days                    = var.log_retention_days
  create_config_recorder                = var.create_config_recorder
  enable_security_hub                   = var.enable_security_hub
  enable_cis_standard                   = var.enable_cis_standard
  enable_aws_fsbp_standard              = var.enable_aws_fsbp_standard
  enable_pci_dss_standard               = var.enable_pci_dss_standard
  pci_dss_standard_arn_version          = var.pci_dss_standard_arn_version
  enable_s3_account_public_access_block = var.enable_s3_account_public_access_block
  tags                                  = local.common_tags
}

# ------------------------------------------------------------------------------
# Domain 4: Identity & Access Management
# ------------------------------------------------------------------------------
module "identity_access" {
  source = "./modules/identity-access"

  name_prefix                       = local.name_prefix
  account_id                        = data.aws_caller_identity.current.account_id
  partition                         = data.aws_partition.current.partition
  minimum_password_length           = var.minimum_password_length
  max_password_age                  = var.max_password_age
  password_reuse_prevention         = var.password_reuse_prevention
  trusted_auditor_principal_arns    = var.trusted_auditor_principal_arns
  trusted_breakglass_principal_arns = var.trusted_breakglass_principal_arns
  enable_access_analyzer            = var.enable_access_analyzer
  tags                              = local.common_tags
}

# ------------------------------------------------------------------------------
# Domain 5: Network Security & Segmentation
# ------------------------------------------------------------------------------
module "network_security" {
  source = "./modules/network-security"

  name_prefix          = local.name_prefix
  account_id           = data.aws_caller_identity.current.account_id
  aws_region           = data.aws_region.current.name
  kms_key_arn          = module.cryptography_kms.kms_key_arn
  log_retention_days   = var.log_retention_days
  vpc_cidr             = var.vpc_cidr
  availability_zones   = var.availability_zones
  public_subnet_cidrs  = var.public_subnet_cidrs
  private_subnet_cidrs = var.private_subnet_cidrs
  cde_subnet_cidrs     = var.cde_subnet_cidrs
  allowed_https_cidrs  = var.allowed_https_cidrs
  enable_nat_gateway   = var.enable_nat_gateway
  tags                 = local.common_tags
}
