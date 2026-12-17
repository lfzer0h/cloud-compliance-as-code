# AWS Module: `network-security`

## Purpose

Provisions a defense-in-depth, multi-tier AWS VPC designed for regulated workloads and PCI DSS Cardholder Data Environment (CDE) isolation:
- **3-Tier Segmentation:** Public ingress subnets (`map_public_ip_on_launch = false`), Private application subnets (optional NAT Gateway), and **Isolated CDE Subnets** with zero internet routing.
- **Locked Default Security Group:** Empties all default ingress/egress rules on the VPC default security group.
- **Hardened CDE Network ACL:** Explicitly denies SSH (TCP 22) and RDP (TCP 3389) from `0.0.0.0/0` and restricts traffic to VPC-internal TLS 443 and ephemeral return ports.
- **TLS-Only Application Security Group:** Restricts ingress to TCP 443 from explicit authorized CIDRs (`0.0.0.0/0` blocked by variable validation).
- **Private S3 Gateway VPC Endpoint:** Keeps S3 traffic on the AWS private backbone with an `aws:PrincipalAccount` condition.
- **Encrypted VPC Flow Logs:** Captures `ALL` VPC traffic metadata to a KMS-encrypted CloudWatch Log Group retained for >= 365 days.

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.8.20 (Networks security), A.8.21, A.8.22 (Segregation of networks), A.8.15 | Enforces strict tier isolation, default-deny filtering, private cloud service routing, and full flow logging. |
| **PCI DSS v4.0.1** | 1.2.1, 1.3.1, 1.3.2, 1.4.1, 4.2.1, 10.2.1 | Isolates CDE subnets from direct internet exposure, blocks public administrative ports, enforces TLS 443, and records flow logs. |
| **NIST CSF 2.0** | PR.IR-01, PR.DS-02, DE.CM-01 | Protects network boundaries through segmentation and continuously monitors network traffic flows. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `vpc_cidr` | `string` | — | Primary VPC IPv4 CIDR block |
| `availability_zones` | `list(string)` | — | Target Availability Zones (>= 2) |
| `public_subnet_cidrs` | `list(string)` | — | Public subnet CIDRs |
| `private_subnet_cidrs` | `list(string)` | — | Private app subnet CIDRs |
| `cde_subnet_cidrs` | `list(string)` | — | Isolated CDE subnet CIDRs |
| `allowed_https_cidrs` | `list(string)` | — | Authorized TLS 443 ingress CIDRs (`0.0.0.0/0` disallowed) |
| `enable_nat_gateway` | `bool` | `false` | Optional NAT Gateway for private app subnets |

## Outputs

| Name | Description |
|---|---|
| `vpc_id` | Compliance VPC ID |
| `public_subnet_ids` | List of public subnet IDs |
| `private_subnet_ids` | List of private application subnet IDs |
| `cde_subnet_ids` | List of isolated CDE subnet IDs |
| `app_https_security_group_id` | Hardened TLS-only application security group ID |
| `s3_vpc_endpoint_id` | Private S3 Gateway VPC Endpoint ID |
| `vpc_flow_log_id` | VPC Flow Log ID |

## Operational Considerations & Limitations

- **Public Web Ingress:** Because `allowed_https_cidrs` rejects `0.0.0.0/0`, internet-facing applications should place an **AWS WAF + Application Load Balancer** in the public subnets and permit only the ALB security group to reach private/CDE application tiers.
- **High-Availability NAT:** Setting `enable_nat_gateway = true` deploys a single NAT Gateway for cost control; production workloads requiring multi-AZ egress resilience should deploy one NAT Gateway per AZ.
- **Administrative Access:** Never open TCP 22/3389 publicly; use **AWS Systems Manager Session Manager** over VPC Interface Endpoints (`ssm`, `ssmmessages`, `ec2messages`).
