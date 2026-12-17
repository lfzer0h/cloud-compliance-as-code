locals {
  create_auditor_role    = length(var.trusted_auditor_principal_arns) > 0
  create_breakglass_role = length(var.trusted_breakglass_principal_arns) > 0
}

# ------------------------------------------------------------------------------
# Account-Level IAM Password Policy (PCI DSS v4.0.1 Req. 8.3.6 / CIS 1.8-1.9)
# ------------------------------------------------------------------------------
resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = var.minimum_password_length
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = var.max_password_age
  password_reuse_prevention      = var.password_reuse_prevention
  hard_expiry                    = false
}

# ------------------------------------------------------------------------------
# IAM Access Analyzer (External Resource Exposure Detection)
# ------------------------------------------------------------------------------
resource "aws_accessanalyzer_analyzer" "account" {
  count         = var.enable_access_analyzer ? 1 : 0
  analyzer_name = "${var.name_prefix}-account-analyzer"
  type          = "ACCOUNT"

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-account-analyzer"
    ControlDomain = "IdentityAndAccess"
  })
}

# ------------------------------------------------------------------------------
# Compliance Permission Boundary (Anti-Tampering & Anti-Escalation Guardrail)
# ------------------------------------------------------------------------------
data "aws_iam_policy_document" "compliance_permission_boundary" {
  # checkov:skip=CKV_AWS_107:iam:UpdateAccessKey is included strictly as a permission boundary ceiling to permit deactivating compromised IAM keys during incident response.
  # checkov:skip=CKV_AWS_109:Permission boundary defines an upper ceiling (does not grant permissions on its own) and explicitly denies boundary/security-control tampering.
  # checkov:skip=CKV_AWS_111:Permission boundary defines the maximum allowed action ceiling for bounded roles; resource scoping is enforced by attached identity policies.
  # checkov:skip=CKV_AWS_290:See CKV_AWS_111 justification above.
  # checkov:skip=CKV_AWS_355:Read/Describe actions and permission boundary ceilings require "*" resource syntax in AWS IAM.
  # checkov:skip=CKV_AWS_356:Read/Describe actions and permission boundary ceilings require "*" resource syntax in AWS IAM.
  # Allow read-only inspection and bounded operational actions within approved services
  statement {
    sid    = "AllowBoundedWorkloadAndAuditServices"
    effect = "Allow"

    actions = [
      "ec2:Describe*",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:CreateNetworkAclEntry",
      "ec2:ReplaceNetworkAclEntry",
      "ec2:StopInstances",
      "iam:Get*",
      "iam:List*",
      "iam:UpdateAccessKey",
      "iam:DeleteAccessKey",
      "cloudtrail:Describe*",
      "cloudtrail:Get*",
      "cloudtrail:List*",
      "cloudtrail:LookupEvents",
      "config:Describe*",
      "config:Get*",
      "config:List*",
      "guardduty:Get*",
      "guardduty:List*",
      "securityhub:Get*",
      "securityhub:List*",
      "securityhub:Describe*",
      "logs:Describe*",
      "logs:FilterLogEvents",
      "logs:GetLogEvents",
      "kms:DescribeKey",
      "kms:GetKeyRotationStatus",
      "kms:List*",
      "s3:GetBucket*",
      "s3:List*"
    ]

    resources = ["*"]
  }

  # Explicit Deny: Prevent disabling or tampering with security & logging controls
  statement {
    sid    = "DenySecurityControlTampering"
    effect = "Deny"

    actions = [
      "cloudtrail:DeleteTrail",
      "cloudtrail:StopLogging",
      "cloudtrail:UpdateTrail",
      "config:DeleteConfigRule",
      "config:DeleteConfigurationRecorder",
      "config:DeleteDeliveryChannel",
      "config:StopConfigurationRecorder",
      "guardduty:DeleteDetector",
      "guardduty:DisassociateFromMasterAccount",
      "guardduty:UpdateDetector",
      "securityhub:DisableSecurityHub",
      "securityhub:BatchDisableStandards",
      "kms:DisableKey",
      "kms:ScheduleKeyDeletion",
      "s3:DeleteBucketPublicAccessBlock",
      "s3:PutAccountPublicAccessBlock",
      "s3:PutBucketPublicAccessBlock"
    ]

    resources = ["*"]
  }

  # Explicit Deny: Prevent privilege escalation by removing or altering permission boundaries
  statement {
    sid    = "DenyPermissionBoundaryBypass"
    effect = "Deny"

    actions = [
      "iam:DeleteRolePermissionsBoundary",
      "iam:DeleteUserPermissionsBoundary",
      "iam:PutRolePermissionsBoundary",
      "iam:PutUserPermissionsBoundary",
      "iam:DeletePolicy",
      "iam:DeletePolicyVersion",
      "iam:CreatePolicyVersion",
      "iam:SetDefaultPolicyVersion"
    ]

    resources = [
      "arn:${var.partition}:iam::${var.account_id}:policy/${var.name_prefix}-compliance-boundary",
      "arn:${var.partition}:iam::${var.account_id}:role/${var.name_prefix}-*"
    ]
  }
}

resource "aws_iam_policy" "compliance_permission_boundary" {
  name        = "${var.name_prefix}-compliance-boundary"
  description = "Permission boundary preventing security control tampering and privilege escalation."
  policy      = data.aws_iam_policy_document.compliance_permission_boundary.json

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-compliance-boundary"
    ControlDomain = "IdentityAndAccess"
  })
}

# ------------------------------------------------------------------------------
# Least-Privilege Security Auditor Role (Read-Only + Mandatory MFA)
# ------------------------------------------------------------------------------
data "aws_iam_policy_document" "auditor_assume" {
  count = local.create_auditor_role ? 1 : 0

  statement {
    sid     = "AllowTrustedAuditorsWithMFA"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = var.trusted_auditor_principal_arns
    }

    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["true"]
    }
  }
}

resource "aws_iam_role" "security_auditor" {
  count                = local.create_auditor_role ? 1 : 0
  name                 = "${var.name_prefix}-security-auditor"
  description          = "Read-only compliance and security audit role enforcing MFA."
  assume_role_policy   = data.aws_iam_policy_document.auditor_assume[0].json
  permissions_boundary = aws_iam_policy.compliance_permission_boundary.arn
  max_session_duration = 3600

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-security-auditor"
    ControlDomain = "IdentityAndAccess"
  })
}

resource "aws_iam_role_policy_attachment" "security_auditor_readonly" {
  count      = local.create_auditor_role ? 1 : 0
  role       = aws_iam_role.security_auditor[0].name
  policy_arn = "arn:${var.partition}:iam::aws:policy/SecurityAudit"
}

# ------------------------------------------------------------------------------
# Scoped Break-Glass Incident Responder Role (1h Session + MFA + Boundary)
# ------------------------------------------------------------------------------
data "aws_iam_policy_document" "breakglass_assume" {
  count = local.create_breakglass_role ? 1 : 0

  statement {
    sid     = "AllowTrustedIncidentRespondersWithMFA"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = var.trusted_breakglass_principal_arns
    }

    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["true"]
    }
  }
}

data "aws_iam_policy_document" "breakglass_containment" {
  # checkov:skip=CKV_AWS_107:iam:UpdateAccessKey allows emergency deactivation of compromised access keys under MFA and 1-hour max session limits.
  # checkov:skip=CKV_AWS_109:Break-glass role is protected by MFA, 1-hour session limit, and compliance_permission_boundary preventing privilege escalation.
  # checkov:skip=CKV_AWS_111:Break-glass incident containment requires account-wide ability to isolate compromised instances/SGs during active incidents.
  # checkov:skip=CKV_AWS_290:See CKV_AWS_111 justification above.
  # checkov:skip=CKV_AWS_355:Emergency containment and Describe/Lookup actions require "*" resource scope within the account.
  # checkov:skip=CKV_AWS_356:Emergency containment and Describe/Lookup actions require "*" resource scope within the account.
  count = local.create_breakglass_role ? 1 : 0

  statement {
    sid    = "AllowIncidentContainmentActions"
    effect = "Allow"

    actions = [
      "ec2:Describe*",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:CreateNetworkAclEntry",
      "ec2:ReplaceNetworkAclEntry",
      "ec2:StopInstances",
      "iam:Get*",
      "iam:List*",
      "iam:UpdateAccessKey",
      "cloudtrail:LookupEvents",
      "guardduty:Get*",
      "guardduty:List*",
      "securityhub:Get*",
      "securityhub:List*"
    ]

    resources = ["*"]
  }
}

resource "aws_iam_role" "breakglass_responder" {
  count                = local.create_breakglass_role ? 1 : 0
  name                 = "${var.name_prefix}-breakglass-responder"
  description          = "Scoped incident containment role with 1-hour max session, MFA, and compliance boundary."
  assume_role_policy   = data.aws_iam_policy_document.breakglass_assume[0].json
  permissions_boundary = aws_iam_policy.compliance_permission_boundary.arn
  max_session_duration = 3600

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-breakglass-responder"
    ControlDomain = "IdentityAndAccess"
  })
}

resource "aws_iam_role_policy" "breakglass_containment" {
  count  = local.create_breakglass_role ? 1 : 0
  name   = "${var.name_prefix}-breakglass-containment"
  role   = aws_iam_role.breakglass_responder[0].id
  policy = data.aws_iam_policy_document.breakglass_containment[0].json
}
