locals {
  key_alias_name = "alias/${var.name_prefix}-compliance-cmk"
}

data "aws_iam_policy_document" "kms_policy" {
  # checkov:skip=CKV_AWS_109:In KMS resource policies, resources=["*"] refers strictly to this CMK; root delegation is AWS-recommended to prevent key lockout.
  # checkov:skip=CKV_AWS_111:KMS resource policy statements are scoped to this key and constrained by aws:SourceAccount and kms:EncryptionContext.
  # checkov:skip=CKV_AWS_356:AWS KMS key policies require resources=["*"] syntax to reference the key itself.
  # Root account delegation prevents key lock-out while still requiring IAM policies for access
  statement {
    sid    = "EnableRootAccountAdministration"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["arn:${var.partition}:iam::${var.account_id}:root"]
    }

    actions   = ["kms:*"]
    resources = ["*"]
  }

  # Optional explicit separation of duties for dedicated KMS key administrators (no data decryption)
  dynamic "statement" {
    for_each = length(var.key_admin_arns) > 0 ? [1] : []
    content {
      sid    = "AllowKeyAdministrators"
      effect = "Allow"

      principals {
        type        = "AWS"
        identifiers = var.key_admin_arns
      }

      actions = [
        "kms:Create*",
        "kms:Describe*",
        "kms:Enable*",
        "kms:List*",
        "kms:Put*",
        "kms:Update*",
        "kms:Revoke*",
        "kms:Disable*",
        "kms:Get*",
        "kms:Delete*",
        "kms:TagResource",
        "kms:UntagResource",
        "kms:ScheduleKeyDeletion",
        "kms:CancelKeyDeletion",
        "kms:RotateKeyOnDemand"
      ]
      resources = ["*"]
    }
  }

  # Allow CloudTrail in this account to encrypt audit logs
  statement {
    sid    = "AllowCloudTrailEncryptLogs"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    actions = [
      "kms:GenerateDataKey*",
      "kms:DescribeKey"
    ]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }

    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:${var.partition}:cloudtrail:*:${var.account_id}:trail/*"]
    }
  }

  # Allow CloudWatch Logs in this region & account to encrypt log groups
  statement {
    sid    = "AllowCloudWatchLogsEncryption"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["logs.${var.aws_region}.amazonaws.com"]
    }

    actions = [
      "kms:Encrypt*",
      "kms:Decrypt*",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*"
    ]
    resources = ["*"]

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${var.partition}:logs:${var.aws_region}:${var.account_id}:log-group:*"]
    }
  }

  # Allow CloudWatch Alarms & SNS in this account to publish encrypted security alerts
  statement {
    sid    = "AllowCloudWatchAndSnsAlerts"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com", "sns.amazonaws.com"]
    }

    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey*"
    ]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }

  # Allow AWS Config in this account to encrypt configuration snapshots and history
  statement {
    sid    = "AllowAwsConfigEncryption"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }

    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey*"
    ]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_kms_key" "compliance" {
  description              = "Customer-Managed KMS Key for ${var.name_prefix} compliance baseline encryption"
  key_usage                = "ENCRYPT_DECRYPT"
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  deletion_window_in_days  = var.deletion_window_in_days
  enable_key_rotation      = true
  rotation_period_in_days  = var.rotation_period_in_days
  multi_region             = false
  policy                   = data.aws_iam_policy_document.kms_policy.json

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-compliance-cmk"
    ControlDomain = "Cryptography"
  })
}

resource "aws_kms_alias" "compliance" {
  name          = local.key_alias_name
  target_key_id = aws_kms_key.compliance.key_id
}

# ------------------------------------------------------------------------------
# Account/Region Preventive Control: Mandatory EBS Encryption with Compliance CMK
# ------------------------------------------------------------------------------
resource "aws_ebs_encryption_by_default" "this" {
  count   = var.enable_ebs_default_encryption ? 1 : 0
  enabled = true
}

resource "aws_ebs_default_kms_key" "this" {
  count   = var.enable_ebs_default_encryption ? 1 : 0
  key_arn = aws_kms_key.compliance.arn

  depends_on = [aws_ebs_encryption_by_default.this]
}
