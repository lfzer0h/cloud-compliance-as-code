locals {
  config_bucket_name = "${var.name_prefix}-config-logs-${var.account_id}-${var.aws_region}"

  managed_config_rules = {
    s3-bucket-public-read-prohibited = {
      identifier  = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
      description = "ISO A.8.24 / PCI 1.2.1 - Prohibits public read access to S3 buckets."
    }
    s3-bucket-ssl-requests-only = {
      identifier  = "S3_BUCKET_SSL_REQUESTS_ONLY"
      description = "ISO A.8.24 / PCI 4.2.1 - Requires S3 bucket policies to deny non-HTTPS requests."
    }
    encrypted-volumes = {
      identifier  = "ENCRYPTED_VOLUMES"
      description = "ISO A.8.24 / PCI 3.5.1 - Verifies EBS volumes attached to EC2 instances are encrypted."
    }
    cloudtrail-enabled = {
      identifier  = "CLOUD_TRAIL_ENABLED"
      description = "ISO A.8.15 / PCI 10.2.1 - Ensures AWS CloudTrail is enabled in the account."
    }
    iam-root-access-key-check = {
      identifier  = "IAM_ROOT_ACCESS_KEY_CHECK"
      description = "ISO A.8.2 / PCI 7.2.2 - Ensures no active root access keys exist."
    }
    root-account-mfa-enabled = {
      identifier  = "ROOT_ACCOUNT_MFA_ENABLED"
      description = "ISO A.8.5 / PCI 8.4.2 - Ensures MFA is enabled on the AWS root account."
    }
    restricted-ssh = {
      identifier  = "INCOMING_SSH_DISABLED"
      description = "ISO A.8.20 / PCI 1.2.1 - Flags security groups permitting unrestricted 0.0.0.0/0 SSH (TCP 22)."
    }
    kms-cmk-not-scheduled-for-deletion = {
      identifier  = "KMS_CMK_NOT_SCHEDULED_FOR_DELETION"
      description = "ISO A.8.24 / PCI 3.6.1 - Flags KMS customer-managed keys pending deletion."
    }
  }
}

# ------------------------------------------------------------------------------
# Dedicated KMS-Encrypted S3 Bucket for AWS Config Snapshots
# ------------------------------------------------------------------------------
resource "aws_s3_bucket" "config" {
  # checkov:skip=CKV_AWS_18:AWS Config delivery bucket stores configuration snapshots; access logging can be attached to an enterprise logging bucket if required.
  # checkov:skip=CKV_AWS_144:Cross-region replication is optional in single-region compliance baselines.
  # checkov:skip=CKV2_AWS_62:Config evaluates rules natively without S3 event notification triggers.
  count         = var.create_config_recorder ? 1 : 0
  bucket        = local.config_bucket_name
  force_destroy = false

  tags = merge(var.tags, {
    Name          = local.config_bucket_name
    ControlDomain = "GovernanceAndCompliance"
  })
}

resource "aws_s3_bucket_ownership_controls" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id

  rule {
    id     = "config-snapshot-retention"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    expiration {
      days = var.log_retention_days
    }
  }
}

data "aws_iam_policy_document" "config_bucket_policy" {
  count = var.create_config_recorder ? 1 : 0

  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    resources = [
      aws_s3_bucket.config[0].arn,
      "${aws_s3_bucket.config[0].arn}/*"
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid     = "AWSConfigBucketPermissionsCheck"
    effect  = "Allow"
    actions = ["s3:GetBucketAcl", "s3:ListBucket"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }

    resources = [aws_s3_bucket.config[0].arn]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }

  statement {
    sid     = "AWSConfigBucketDelivery"
    effect  = "Allow"
    actions = ["s3:PutObject"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }

    resources = ["${aws_s3_bucket.config[0].arn}/AWSLogs/${var.account_id}/Config/*"]

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_s3_bucket_policy" "config" {
  count  = var.create_config_recorder ? 1 : 0
  bucket = aws_s3_bucket.config[0].id
  policy = data.aws_iam_policy_document.config_bucket_policy[0].json
}

# ------------------------------------------------------------------------------
# AWS Config Recorder, IAM Service Role & Delivery Channel
# ------------------------------------------------------------------------------
data "aws_iam_policy_document" "config_assume" {
  count = var.create_config_recorder ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  count              = var.create_config_recorder ? 1 : 0
  name               = "${var.name_prefix}-aws-config-role"
  assume_role_policy = data.aws_iam_policy_document.config_assume[0].json

  tags = merge(var.tags, {
    ControlDomain = "GovernanceAndCompliance"
  })
}

resource "aws_iam_role_policy_attachment" "config_managed" {
  count      = var.create_config_recorder ? 1 : 0
  role       = aws_iam_role.config[0].name
  policy_arn = "arn:${var.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

data "aws_iam_policy_document" "config_s3_kms" {
  count = var.create_config_recorder ? 1 : 0

  statement {
    sid    = "AllowConfigS3Delivery"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:PutObjectAcl"
    ]
    resources = ["${aws_s3_bucket.config[0].arn}/AWSLogs/${var.account_id}/Config/*"]
  }

  statement {
    sid       = "AllowConfigBucketAclCheck"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.config[0].arn]
  }

  statement {
    sid    = "AllowConfigKmsEncrypt"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey*"
    ]
    resources = [var.kms_key_arn]
  }
}

resource "aws_iam_role_policy" "config_s3_kms" {
  count  = var.create_config_recorder ? 1 : 0
  name   = "${var.name_prefix}-config-s3-kms"
  role   = aws_iam_role.config[0].id
  policy = data.aws_iam_policy_document.config_s3_kms[0].json
}

resource "aws_config_configuration_recorder" "this" {
  count    = var.create_config_recorder ? 1 : 0
  name     = "${var.name_prefix}-recorder"
  role_arn = aws_iam_role.config[0].arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "this" {
  count          = var.create_config_recorder ? 1 : 0
  name           = "${var.name_prefix}-delivery-channel"
  s3_bucket_name = aws_s3_bucket.config[0].bucket
  s3_kms_key_arn = var.kms_key_arn

  snapshot_delivery_properties {
    delivery_frequency = "Six_Hours"
  }

  depends_on = [aws_config_configuration_recorder.this]
}

resource "aws_config_configuration_recorder_status" "this" {
  count      = var.create_config_recorder ? 1 : 0
  name       = aws_config_configuration_recorder.this[0].name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.this]
}

# ------------------------------------------------------------------------------
# AWS Config Managed Compliance Rules (Common Controls)
# ------------------------------------------------------------------------------
resource "aws_config_config_rule" "managed" {
  for_each    = local.managed_config_rules
  name        = "${var.name_prefix}-${each.key}"
  description = each.value.description

  source {
    owner             = "AWS"
    source_identifier = each.value.identifier
  }

  tags = merge(var.tags, {
    ControlDomain = "GovernanceAndCompliance"
  })

  depends_on = [aws_config_configuration_recorder_status.this]
}

# ------------------------------------------------------------------------------
# AWS Security Hub & Standards Subscriptions
# ------------------------------------------------------------------------------
resource "aws_securityhub_account" "this" {
  count                     = var.enable_security_hub ? 1 : 0
  enable_default_standards  = false
  control_finding_generator = "SECURITY_CONTROL"
}

resource "aws_securityhub_standards_subscription" "cis" {
  count         = var.enable_security_hub && var.enable_cis_standard ? 1 : 0
  standards_arn = "arn:${var.partition}:securityhub:${var.aws_region}::standards/cis-aws-foundations-benchmark/v/1.4.0"

  depends_on = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "aws_fsbp" {
  count         = var.enable_security_hub && var.enable_aws_fsbp_standard ? 1 : 0
  standards_arn = "arn:${var.partition}:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"

  depends_on = [aws_securityhub_account.this]
}

# NOTE: Verify the supported PCI DSS standard version ARN in your target AWS region
# before running `terraform apply` via: `aws securityhub describe-standards`.
resource "aws_securityhub_standards_subscription" "pci_dss" {
  count         = var.enable_security_hub && var.enable_pci_dss_standard ? 1 : 0
  standards_arn = "arn:${var.partition}:securityhub:${var.aws_region}::standards/pci-dss/v/${var.pci_dss_standard_arn_version}"

  depends_on = [aws_securityhub_account.this]
}

# ------------------------------------------------------------------------------
# Account-Wide Preventive Control: S3 Account Public Access Block
# ------------------------------------------------------------------------------
resource "aws_s3_account_public_access_block" "this" {
  count                   = var.enable_s3_account_public_access_block ? 1 : 0
  account_id              = var.account_id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
