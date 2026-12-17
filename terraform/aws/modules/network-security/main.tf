locals {
  az_count = length(var.availability_zones)
}

# ------------------------------------------------------------------------------
# Segmented Compliance VPC & Locked Default Security Group
# ------------------------------------------------------------------------------
resource "aws_vpc" "compliance" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-vpc"
    ControlDomain = "NetworkSecurity"
  })
}

# Lock down the VPC default security group with zero ingress/egress rules (CIS 5.3 / PCI 1.2.1)
resource "aws_default_security_group" "locked" {
  vpc_id = aws_vpc.compliance.id

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-default-sg-locked"
    ControlDomain = "NetworkSecurity"
  })
}

# ------------------------------------------------------------------------------
# Tier 1: Public Ingress Subnets (No Auto-Assign Public IP)
# ------------------------------------------------------------------------------
resource "aws_subnet" "public" {
  count                   = length(var.public_subnet_cidrs)
  vpc_id                  = aws_vpc.compliance.id
  cidr_block              = var.public_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index % local.az_count]
  map_public_ip_on_launch = false

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-public-${count.index + 1}"
    Tier          = "Public"
    ControlDomain = "NetworkSecurity"
  })
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.compliance.id

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-igw"
    ControlDomain = "NetworkSecurity"
  })
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.compliance.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-public-rt"
    Tier          = "Public"
    ControlDomain = "NetworkSecurity"
  })
}

resource "aws_route_table_association" "public" {
  count          = length(aws_subnet.public)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# ------------------------------------------------------------------------------
# Tier 2: Private Application Subnets (Optional NAT Gateway)
# ------------------------------------------------------------------------------
resource "aws_subnet" "private" {
  count                   = length(var.private_subnet_cidrs)
  vpc_id                  = aws_vpc.compliance.id
  cidr_block              = var.private_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index % local.az_count]
  map_public_ip_on_launch = false

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-private-${count.index + 1}"
    Tier          = "PrivateApp"
    ControlDomain = "NetworkSecurity"
  })
}

resource "aws_eip" "nat" {
  count  = var.enable_nat_gateway ? 1 : 0
  domain = "vpc"

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-nat-eip"
    ControlDomain = "NetworkSecurity"
  })
}

resource "aws_nat_gateway" "this" {
  count         = var.enable_nat_gateway ? 1 : 0
  allocation_id = aws_eip.nat[0].id
  subnet_id     = aws_subnet.public[0].id

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-nat-gw"
    ControlDomain = "NetworkSecurity"
  })

  depends_on = [aws_internet_gateway.this]
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.compliance.id

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-private-rt"
    Tier          = "PrivateApp"
    ControlDomain = "NetworkSecurity"
  })
}

resource "aws_route" "private_nat" {
  count                  = var.enable_nat_gateway ? 1 : 0
  route_table_id         = aws_route_table.private.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this[0].id
}

resource "aws_route_table_association" "private" {
  count          = length(aws_subnet.private)
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# ------------------------------------------------------------------------------
# Tier 3: Isolated CDE / Sensitive Data Subnets (Zero Internet Route)
# ------------------------------------------------------------------------------
resource "aws_subnet" "cde_isolated" {
  count                   = length(var.cde_subnet_cidrs)
  vpc_id                  = aws_vpc.compliance.id
  cidr_block              = var.cde_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index % local.az_count]
  map_public_ip_on_launch = false

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-cde-isolated-${count.index + 1}"
    Tier          = "IsolatedCDE"
    ControlDomain = "NetworkSecurity"
  })
}

resource "aws_route_table" "cde_isolated" {
  vpc_id = aws_vpc.compliance.id

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-cde-isolated-rt"
    Tier          = "IsolatedCDE"
    ControlDomain = "NetworkSecurity"
  })
}

resource "aws_route_table_association" "cde_isolated" {
  count          = length(aws_subnet.cde_isolated)
  subnet_id      = aws_subnet.cde_isolated[count.index].id
  route_table_id = aws_route_table.cde_isolated.id
}

# Hardened Network ACL for Isolated CDE Tier (Explicitly Denies SSH & RDP)
resource "aws_network_acl" "cde_isolated" {
  vpc_id     = aws_vpc.compliance.id
  subnet_ids = aws_subnet.cde_isolated[*].id

  # Explicit Deny SSH (TCP 22)
  ingress {
    protocol   = "tcp"
    rule_no    = 50
    action     = "deny"
    cidr_block = "0.0.0.0/0"
    from_port  = 22
    to_port    = 22
  }

  # Explicit Deny RDP (TCP 3389)
  ingress {
    protocol   = "tcp"
    rule_no    = 60
    action     = "deny"
    cidr_block = "0.0.0.0/0"
    from_port  = 3389
    to_port    = 3389
  }

  # Allow HTTPS (TCP 443) strictly from VPC internal CIDR
  ingress {
    protocol   = "tcp"
    rule_no    = 100
    action     = "allow"
    cidr_block = var.vpc_cidr
    from_port  = 443
    to_port    = 443
  }

  # Allow ephemeral return traffic strictly within VPC CIDR
  ingress {
    protocol   = "tcp"
    rule_no    = 110
    action     = "allow"
    cidr_block = var.vpc_cidr
    from_port  = 1024
    to_port    = 65535
  }

  # Egress HTTPS strictly to VPC internal CIDR
  egress {
    protocol   = "tcp"
    rule_no    = 100
    action     = "allow"
    cidr_block = var.vpc_cidr
    from_port  = 443
    to_port    = 443
  }

  # Egress ephemeral responses strictly to VPC internal CIDR
  egress {
    protocol   = "tcp"
    rule_no    = 110
    action     = "allow"
    cidr_block = var.vpc_cidr
    from_port  = 1024
    to_port    = 65535
  }

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-cde-nacl"
    ControlDomain = "NetworkSecurity"
  })
}

# ------------------------------------------------------------------------------
# Hardened Application Security Group (TLS 443 Only, No Public Admin Ports)
# ------------------------------------------------------------------------------
resource "aws_security_group" "app_https" {
  # checkov:skip=CKV2_AWS_5:Reference security group exported by this baseline module for attachment by downstream application workloads.
  name        = "${var.name_prefix}-app-https-sg"
  description = "Least-privilege security group permitting only TLS 443 from authorized CIDRs."
  vpc_id      = aws_vpc.compliance.id

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-app-https-sg"
    ControlDomain = "NetworkSecurity"
  })
}

resource "aws_vpc_security_group_ingress_rule" "app_https_ingress" {
  for_each          = toset(var.allowed_https_cidrs)
  security_group_id = aws_security_group.app_https.id
  description       = "Allow TLS 443 ingress strictly from authorized source CIDR ${each.value}."
  cidr_ipv4         = each.value
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"

  tags = var.tags
}

resource "aws_vpc_security_group_egress_rule" "app_https_vpc_egress" {
  security_group_id = aws_security_group.app_https.id
  description       = "Allow TLS 443 egress strictly within the compliance VPC CIDR."
  cidr_ipv4         = var.vpc_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"

  tags = var.tags
}

# ------------------------------------------------------------------------------
# Private S3 Gateway VPC Endpoint (Keeps S3 Traffic Off the Public Internet)
# ------------------------------------------------------------------------------
data "aws_iam_policy_document" "s3_endpoint_policy" {
  statement {
    sid       = "AllowAccountPrincipalsOnly"
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
    resources = ["*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.compliance.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id, aws_route_table.cde_isolated.id]
  policy            = data.aws_iam_policy_document.s3_endpoint_policy.json

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-s3-vpce"
    ControlDomain = "NetworkSecurity"
  })
}

# ------------------------------------------------------------------------------
# Encrypted VPC Flow Logs (All Traffic -> KMS-Encrypted CloudWatch Logs)
# ------------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc/flow-logs/${var.name_prefix}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-vpc-flow-logs"
    ControlDomain = "NetworkSecurity"
  })
}

data "aws_iam_policy_document" "flow_logs_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role" "flow_logs" {
  name               = "${var.name_prefix}-vpc-flow-logs-role"
  assume_role_policy = data.aws_iam_policy_document.flow_logs_assume.json

  tags = merge(var.tags, {
    ControlDomain = "NetworkSecurity"
  })
}

data "aws_iam_policy_document" "flow_logs_delivery" {
  statement {
    sid    = "AllowVpcFlowLogsDelivery"
    effect = "Allow"

    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogGroups",
      "logs:DescribeLogStreams"
    ]

    resources = ["${aws_cloudwatch_log_group.vpc_flow_logs.arn}:*"]
  }
}

resource "aws_iam_role_policy" "flow_logs" {
  name   = "${var.name_prefix}-vpc-flow-logs-delivery"
  role   = aws_iam_role.flow_logs.id
  policy = data.aws_iam_policy_document.flow_logs_delivery.json
}

resource "aws_flow_log" "vpc" {
  vpc_id               = aws_vpc.compliance.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs.arn
  iam_role_arn         = aws_iam_role.flow_logs.arn

  tags = merge(var.tags, {
    Name          = "${var.name_prefix}-vpc-flow-log"
    ControlDomain = "NetworkSecurity"
  })
}
