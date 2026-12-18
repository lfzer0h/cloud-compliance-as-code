# Cloud Compliance-as-Code (`cloud-compliance-as-code`)

[![Security CI](https://github.com/lfzer0h/cloud-compliance-as-code/actions/workflows/security-ci.yml/badge.svg)](https://github.com/lfzer0h/cloud-compliance-as-code/actions/workflows/security-ci.yml)
[![Terraform](https://img.shields.io/badge/Terraform-%3E%3D1.6.0-623CE4?logo=terraform)](https://www.terraform.io/)
[![AWS](https://img.shields.io/badge/AWS-Provider_~%3E5.80-FF9900?logo=amazonaws)](https://registry.terraform.io/providers/hashicorp/aws/latest)
[![Azure](https://img.shields.io/badge/Azure-Provider_~%3E4.14-0078D4?logo=microsoftazure)](https://registry.terraform.io/providers/hashicorp/azurerm/latest)
[![Compliance](https://img.shields.io/badge/Frameworks-ISO27001%20%7C%20PCIDSS%204.0.1%20%7C%20NIST%20CSF%202.0-2E8B57)](#-multi-framework-control-matrix)

An audit-ready, modular **Multi-Framework Compliance-as-Code** baseline in Terraform for **AWS** and **Microsoft Azure**.

Instead of maintaining separate configurations per standard, this repository uses a **Common Controls Architecture**: each security module enforces real cloud controls that simultaneously satisfy overlapping requirements across:

- **ISO/IEC 27001:2022** (Annex A Organizational & Technological Controls)
- **PCI DSS v4.0.1** (Payment Card Industry Data Security Standard)
- **NIST Cybersecurity Framework (CSF) 2.0** (Govern, Identify, Protect, Detect, Respond)

---

## Table of Contents

1. [Architecture Overview](#-architecture-overview)
2. [Repository Structure](#-repository-structure)
3. [Prerequisites](#-prerequisites)
4. [Quick Start: Local Validation (No Cloud Account Needed)](#-quick-start-local-validation-no-cloud-account-needed)
5. [Deploying on AWS](#-deploying-on-aws)
6. [Deploying on Azure](#-deploying-on-azure)
7. [Consuming Individual Modules (Standalone Usage)](#-consuming-individual-modules-standalone-usage)
8. [Remote State Configuration (Production)](#-remote-state-configuration-production)
9. [Post-Deployment Audit Verification](#-post-deployment-audit-verification)
10. [Multi-Framework Control Matrix](#-multi-framework-control-matrix)
11. [Shift-Left DevSecOps CI Pipeline](#-shift-left-devsecops-ci-pipeline)
12. [Scope & Shared Responsibility](#-scope--shared-responsibility)

---

## 📐 Architecture Overview

![Cloud Compliance-as-Code — Multi-Framework Common Controls Architecture](assets/architecture.jpg)

### Design Principles

- 🔐 **Encryption Everywhere:** KMS CMK with annual rotation in AWS; Key Vault with RBAC, purge protection, 90-day soft delete, and auto-rotating RSA-4096 key in Azure. TLS 1.2+ enforced in transit.
- 🔑 **Least Privilege & Zero Secrets in Code:** No hardcoded credentials, account IDs, or subscription IDs. MFA-conditioned IAM roles, permission boundaries, custom Azure RBAC roles, and passwordless Managed Identities.
- 🌐 **Defense-in-Depth Networking:** Isolated CDE/sensitive tiers with no direct internet routing, explicit blocks on SSH (22) and RDP (3389), locked default security groups, and private service endpoints.
- 🧱 **Clean Terraform Layout:** Each cloud root cleanly separates `provider.tf`, `main.tf`, `variables.tf`, and `outputs.tf`, with self-contained modules and per-module `README.md` guides.

---

## 📂 Repository Structure

```text
cloud-compliance-as-code/
├── .github/
│   └── workflows/
│       └── security-ci.yml         # Automated fmt, validate, TFLint, Checkov & Gitleaks checks
├── assets/
│   └── architecture.jpg            # Multi-Framework Common Controls architecture diagram
├── terraform/
│   ├── aws/
│   │   ├── .tflint.hcl             # TFLint ruleset for root-centralized providers
│   │   ├── provider.tf             # Terraform version & AWS provider configuration
│   │   ├── main.tf                 # Root locals & module orchestration
│   │   ├── variables.tf            # Validated input variables
│   │   ├── outputs.tf              # Key ARNs, IDs & compliance metadata
│   │   └── modules/
│   │       ├── cryptography-kms/   # KMS CMK, automatic rotation, scoped key policy
│   │       ├── logging-monitoring/ # Multi-region CloudTrail, encrypted S3, GuardDuty, CIS/PCI alarms
│   │       ├── governance-config/  # AWS Config recorder, 8 managed rules, Security Hub standards
│   │       ├── identity-access/    # Password policy, Access Analyzer, boundary, MFA roles
│   │       └── network-security/   # 3-tier VPC (public/private/CDE), Flow Logs, locked default SG, NACLs
│   └── azure/
│       ├── .tflint.hcl             # TFLint ruleset for root-centralized providers
│       ├── provider.tf             # Terraform version & AzureRM provider configuration
│       ├── main.tf                 # Resource Group, locals & module orchestration
│       ├── variables.tf            # Validated input variables
│       ├── outputs.tf              # Resource IDs, Key Vault URI & compliance metadata
│       └── modules/
│           ├── cryptography-kv/    # Key Vault RBAC, purge protection, soft delete, RSA-4096 CMK
│           ├── logging-monitoring/ # Log Analytics (365d), TLS 1.2 archive storage, Activity Log alerts
│           ├── governance-policy/  # Custom Azure Policy initiative & assignment, optional Defender
│           ├── identity-access/    # Custom least-privilege RBAC roles, Managed Identity, CanNotDelete lock
│           └── network-security/   # 3-tier VNet, deny-all NSGs, Key Vault Private Endpoint & Private DNS
├── .gitignore
├── .gitlab-ci.yml                  # GitLab CI/CD pipeline (fmt, validate, TFLint, Checkov, Gitleaks)
└── README.md
```

---

## 🔧 Prerequisites

| Tool | Minimum Version | Purpose |
|---|---|---|
| Terraform CLI | `>= 1.6.0` | Provisioning and schema validation |
| AWS CLI *(AWS only)* | `>= 2.15` | Authentication and audit checks |
| Azure CLI *(Azure only)* | `>= 2.60` | Authentication and subscription selection |
| TFLint *(optional local)* | `>= 0.53` | Provider-aware IaC linting |
| Checkov *(optional local)* | `>= 3.2` | Shift-left compliance scanning |

**Required Cloud Permissions:**
- **AWS:** An IAM role (via AWS IAM Identity Center / OIDC — avoid root or static keys) with permissions for KMS, S3, CloudTrail, GuardDuty, CloudWatch Logs, SNS, AWS Config, Security Hub, IAM, Access Analyzer, and EC2/VPC.
- **Azure:** `Owner` (or `Contributor` + `User Access Administrator`) on the target subscription or resource group to create custom RBAC roles, role assignments, Key Vault RBAC, Policy assignments, and Management Locks.

---

## ⚡ Quick Start: Local Validation (No Cloud Account Needed)

You can format-check and validate both stacks locally without any cloud credentials:

```bash
# 1. Verify Terraform formatting across the entire repository
terraform fmt -check -recursive terraform/

# 2. Validate AWS configuration
cd terraform/aws
terraform init -backend=false
terraform validate

# 3. Validate Azure configuration
cd ../azure
terraform init -backend=false
terraform validate
```

*(Optional)* Run static security checks locally:

```bash
checkov -d terraform/ --framework terraform
tflint --chdir=terraform/aws --init && tflint --chdir=terraform/aws --recursive --config="$(pwd)/terraform/aws/.tflint.hcl"
tflint --chdir=terraform/azure --init && tflint --chdir=terraform/azure --recursive --config="$(pwd)/terraform/azure/.tflint.hcl"
```

---

## 🚀 Deploying on AWS

### Step 1: Create `terraform/aws/terraform.tfvars` (Git-Ignored)

Never commit `*.tfvars` files. Create `terraform/aws/terraform.tfvars` with your environment values:

```hcl
project_name        = "cloud-compliance"
environment         = "prod"
aws_region          = "us-east-1"
owner               = "cloud-security-team"
cost_center         = "SEC-001"
data_classification = "Confidential-CDE"

# Logging & Alerting
log_retention_days = 365
alert_email        = "soc-alerts@example.com" # Optional: sends SNS confirmation email

# Governance
create_config_recorder   = true # Set false if Control Tower already manages a recorder in this region
enable_guardduty         = true # Set false if managed by AWS Organizations delegated admin
enable_security_hub      = true
enable_cis_standard      = true
enable_aws_fsbp_standard = true
enable_pci_dss_standard  = true

# Identity (provide real IAM Identity Center / SSO role ARNs)
trusted_auditor_principal_arns    = ["arn:aws:iam::123456789012:role/SSO-SecurityAuditors"]
trusted_breakglass_principal_arns = ["arn:aws:iam::123456789012:role/SSO-IncidentResponse"]

# Network
vpc_cidr             = "10.20.0.0/16"
availability_zones   = ["us-east-1a", "us-east-1b"]
public_subnet_cidrs  = ["10.20.1.0/24", "10.20.2.0/24"]
private_subnet_cidrs = ["10.20.11.0/24", "10.20.12.0/24"]
cde_subnet_cidrs     = ["10.20.21.0/24", "10.20.22.0/24"]
enable_nat_gateway   = false # Set true if private app subnets need outbound internet access
```

### Step 2: Initialize, Plan & Apply

```bash
cd terraform/aws
terraform init
terraform plan -out=aws-compliance.tfplan
terraform apply aws-compliance.tfplan
```

> ⚠️ **Before Applying on AWS:**
> - **Single-Region Limits:** AWS allows only one AWS Config recorder and one GuardDuty detector per account/region. Toggle `create_config_recorder = false` or `enable_guardduty = false` if managed centrally.
> - **Security Hub PCI DSS Version:** Run `aws securityhub describe-standards` in your target region to verify the supported PCI DSS standard version ARN (`pci_dss_standard_arn_version`, default `"3.2.1"`).

---

## 🌐 Deploying on Azure

### Step 1: Create `terraform/azure/terraform.tfvars` (Git-Ignored)

Create `terraform/azure/terraform.tfvars`:

```hcl
project_name        = "cloudcomp"
environment         = "prod"
location            = "eastus2"
owner               = "cloud-security-team"
cost_center         = "SEC-001"
data_classification = "Confidential-CDE"

# Cryptography
key_vault_public_network_access_enabled = false # Private Endpoint recommended
key_vault_allowed_ip_ranges             = []

# Logging & Alerting
log_retention_days  = 365
alert_email_address = "soc-alerts@example.com"

# Governance & Protection
enable_defender_for_cloud = false # Requires Subscription Owner/Security Admin and incurs cost
enable_delete_lock        = true  # Set false before intentional `terraform destroy`

# Network
vnet_address_space           = ["10.30.0.0/16"]
app_subnet_prefix            = "10.30.1.0/24"
cde_subnet_prefix            = "10.30.2.0/24"
private_endpoint_subnet_cidr = "10.30.3.0/24"
allowed_https_source_prefix  = "10.30.0.0/16"
```

### Step 2: Authenticate, Plan & Apply

```bash
az login
az account set --subscription "<SUBSCRIPTION_ID>"

cd terraform/azure
terraform init
terraform plan -out=azure-compliance.tfplan
terraform apply azure-compliance.tfplan
```

> ⚠️ **Before Applying on Azure:**
> - **Private Key Vault Bootstrap:** Creating `azurerm_key_vault_key` requires data-plane connectivity to Key Vault. With `key_vault_public_network_access_enabled = false`, run Terraform from a runner with private VNet connectivity (or temporarily allow the CI runner IP via `key_vault_allowed_ip_ranges` during initial key creation).
> - **Purge Protection & Delete Lock:** `purge_protection_enabled = true` reserves deleted vault names for 90 days. Before destroying a sandbox, set `enable_delete_lock = false` and apply first.

---

## 🧩 Consuming Individual Modules (Standalone Usage)

You do not need to deploy the entire baseline at once. You can either **apply a single module directly from this repository** using `-target`, or **import any module independently** into an existing Terraform project.

### Option A: Apply a Single Module Directly from This Repository (`-target`)

From `terraform/aws` or `terraform/azure`, target any specific domain module (Terraform automatically resolves and includes required upstream dependencies such as the KMS key or Azure Resource Group):

```bash
cd terraform/aws   # or: cd terraform/azure
terraform init

# Recommended two-step plan & apply for a single module
terraform plan -target=module.network_security -out=module.tfplan
terraform apply module.tfplan

# (Optional) Target multiple specific modules in one run
terraform plan -target=module.cryptography_kms -target=module.network_security -out=module.tfplan
```

| Domain | AWS `-target` Flag (`terraform/aws`) | Azure `-target` Flag (`terraform/azure`) |
|---|---|---|
| **1. Cryptography** | `-target=module.cryptography_kms` | `-target=module.cryptography_kv` |
| **2. Logging & Detection** | `-target=module.logging_monitoring` | `-target=module.logging_monitoring` |
| **3. Governance** | `-target=module.governance_config` | `-target=module.governance_policy` |
| **4. Identity & Access** | `-target=module.identity_access` | `-target=module.identity_access` |
| **5. Network Security** | `-target=module.network_security` | `-target=module.network_security` |

### Option B: Import an Individual Module into Your Own Terraform Project

Every module under `terraform/aws/modules/*` and `terraform/azure/modules/*` is self-contained and can be referenced from another repository via a versioned Git URL (or local path):

```hcl
data "aws_caller_identity" "current" {}

module "secure_network" {
  source = "git::https://github.com/lfzer0h/cloud-compliance-as-code.git//terraform/aws/modules/network-security?ref=v1.0.0"

  name_prefix        = "payments-prod"
  account_id         = data.aws_caller_identity.current.account_id
  aws_region         = "us-east-1"
  kms_key_arn        = "arn:aws:kms:us-east-1:123456789012:key/<EXISTING_CMK_ID>" # Encrypts VPC Flow Logs
  log_retention_days = 365

  # 3-Tier Segmentation (Public Ingress / Private App / Isolated CDE)
  vpc_cidr             = "10.50.0.0/16"
  availability_zones   = ["us-east-1a", "us-east-1b"]
  public_subnet_cidrs  = ["10.50.1.0/24", "10.50.2.0/24"]   # WAF + ALB / NAT Gateway only
  private_subnet_cidrs = ["10.50.11.0/24", "10.50.12.0/24"] # Application compute (ECS, EKS, EC2)
  cde_subnet_cidrs     = ["10.50.21.0/24", "10.50.22.0/24"] # Databases & sensitive data (no internet route)

  # Permit TLS 443 inbound strictly from public ALB subnets (0.0.0.0/0 is rejected by input validation)
  allowed_https_cidrs = ["10.50.1.0/24", "10.50.2.0/24"]
  enable_nat_gateway  = true

  tags = {
    Environment          = "prod"
    DataClassification   = "Confidential-CDE"
    ComplianceFrameworks = "ISO27001:2022|PCIDSS:4.0.1|NISTCSF:2.0"
  }
}

# Downstream workloads consume the hardened network outputs:
# - Public ALB subnets:       module.secure_network.public_subnet_ids
# - App tier subnets & SG:    module.secure_network.private_subnet_ids / module.secure_network.app_https_security_group_id
# - Isolated CDE DB subnets:  module.secure_network.cde_subnet_ids
```

---

## 🔒 Remote State Configuration (Production)

Root `provider.tf` files intentionally omit hardcoded `backend` blocks so CI can run `terraform init -backend=false`. For real deployments, pass a partial backend config:

<details>
<summary><strong>AWS S3 + DynamoDB Remote Backend Example</strong></summary>

Create `terraform/aws/backend.hcl` (git-ignored) and add `backend "s3" {}` inside `terraform {}` in `terraform/aws/provider.tf`:

```hcl
bucket         = "org-terraform-state-prod"
key            = "cloud-compliance/aws/terraform.tfstate"
region         = "us-east-1"
encrypt        = true
kms_key_id     = "arn:aws:kms:us-east-1:<ACCOUNT_ID>:key/<STATE_KEY_ID>"
dynamodb_table = "org-terraform-locks"
```

```bash
cd terraform/aws && terraform init -backend-config=backend.hcl
```
</details>

<details>
<summary><strong>Azure Storage Remote Backend Example (Entra ID Auth)</strong></summary>

Create `terraform/azure/backend.hcl` (git-ignored) and add `backend "azurerm" {}` inside `terraform {}` in `terraform/azure/provider.tf`:

```hcl
resource_group_name  = "rg-terraform-state-prod"
storage_account_name = "sttfstatecomplianceprod"
container_name       = "tfstate"
key                  = "cloud-compliance-azure.tfstate"
use_azuread_auth     = true
```

```bash
cd terraform/azure && terraform init -backend-config=backend.hcl
```
</details>

---

## 🔎 Post-Deployment Audit Verification

### AWS Evidence Commands

```bash
# Verify KMS automatic key rotation
aws kms get-key-rotation-status --key-id "$(terraform -chdir=terraform/aws output -raw kms_key_id)"

# Verify multi-region CloudTrail, log file validation & KMS encryption
aws cloudtrail describe-trails \
  --query 'trailList[*].{Name:Name,MultiRegion:IsMultiRegionTrail,Validation:LogFileValidationEnabled,KMS:KmsKeyId}'

# Verify AWS Config compliance summary & IAM password policy
aws configservice get-compliance-summary-by-config-rule
aws iam get-account-password-policy
```

### Azure Evidence Commands

```bash
# Verify Key Vault RBAC, Soft Delete, Purge Protection & Public Access
az keyvault show --id "$(terraform -chdir=terraform/azure output -raw key_vault_id)" \
  --query '{name:name,rbac:properties.enableRbacAuthorization,purgeProtection:properties.enablePurgeProtection,softDeleteDays:properties.softDeleteRetentionInDays,publicAccess:properties.publicNetworkAccess}'

# Verify Azure Policy compliance state & Resource Group lock
az policy state summarize --resource-group "$(terraform -chdir=terraform/azure output -raw resource_group_name)"
az lock list --resource-group "$(terraform -chdir=terraform/azure output -raw resource_group_name)"
```

---

## 📊 Multi-Framework Control Matrix

### Domain Summary

| Control Domain | AWS Module | Azure Module | ISO/IEC 27001:2022 | PCI DSS v4.0.1 | NIST CSF 2.0 |
|---|---|---|---|---|---|
| **1. Cryptography & Key Management** | `cryptography-kms` (+ EBS Default Encryption) | `cryptography-kv` | A.8.24, A.5.15, A.8.13 | 3.5.1, 3.6.1, 3.7.1–3.7.4 | PR.DS-01, PR.DS-11, PR.AA-05 |
| **2. Logging, Monitoring & Detection** | `logging-monitoring` (+ Object Lock WORM & Inspector v2) | `logging-monitoring` | A.8.8, A.8.15, A.8.16 | 6.3.1, 10.2.1, 10.3.1–10.3.4, 10.4.1, 10.5.1 | PR.PS-04, DE.CM-01, DE.CM-06, DE.CM-09, ID.RA-01 |
| **3. Governance & Continuous Compliance** | `governance-config` (+ S3 Account Public Access Block) | `governance-policy` | A.5.1, A.5.9, A.5.36, A.8.9 | 2.2.1, 2.2.2, 11.5.1, 12.1.1, 12.5.1 | GV.OC-03, GV.OV-03, ID.AM-01, PR.PS-01 |
| **4. Identity & Access Management** | `identity-access` | `identity-access` | A.5.15–A.5.18, A.8.2, A.8.5 | 7.2.1–7.2.5, 8.2.1, 8.3.1, 8.3.6, 8.6.1 | PR.AA-01, PR.AA-02, PR.AA-03, PR.AA-05 |
| **5. Network Security & Segmentation** | `network-security` | `network-security` | A.8.20, A.8.21, A.8.22 | 1.2.1, 1.3.1, 1.3.2, 1.4.1, 4.2.1 | PR.IR-01, PR.DS-02, DE.CM-01 |

### Granular Technical Control Traceability

<details>
<summary><strong>Expand Full Control-to-Code Traceability Table (19 Common Controls)</strong></summary>

| Control ID | Technical Control | AWS Implementation | Azure Implementation | ISO/IEC 27001:2022 | PCI DSS v4.0.1 | NIST CSF 2.0 |
|---|---|---|---|---|---|---|
| **CC-CRY-01** | Customer-managed encryption keys & default disk encryption | `aws_kms_key` (AES-256-GCM) + `aws_ebs_encryption_by_default` + `aws_ebs_default_kms_key` | `azurerm_key_vault_key` (RSA-4096) | A.8.24 | 3.5.1, 3.6.1 | PR.DS-01 |
| **CC-CRY-02** | Automated key rotation | `enable_key_rotation = true` (`rotation_period_in_days`) | `rotation_policy` (`expire_after = P1Y`, auto-rotate `P30D`) | A.8.24 | 3.7.4 | PR.DS-01 |
| **CC-CRY-03** | Key destruction protection | `deletion_window_in_days = 30` | `soft_delete_retention_days = 90`, `purge_protection_enabled = true` | A.8.24, A.8.13 | 3.6.1.2, 3.7.5 | PR.DS-01, PR.DS-11 |
| **CC-CRY-04** | Least-privilege key administration | Scoped KMS policy (`aws:SourceAccount`, `kms:EncryptionContext`) | `rbac_authorization_enabled = true`, default-deny `network_acls` | A.5.15, A.8.24 | 3.6.1.1, 7.2.2 | PR.AA-05, PR.DS-01 |
| **CC-LOG-01** | Centralized control-plane audit trail | Multi-region `aws_cloudtrail` + log file validation | `azurerm_log_analytics_workspace` + `azurerm_monitor_diagnostic_setting` | A.8.15 | 10.2.1 | DE.CM-09, PR.PS-04 |
| **CC-LOG-02** | Tamper-resistant encrypted audit retention (>= 365d) | KMS S3 bucket with **S3 Object Lock (WORM)**, versioning, TLS-only, 365d+ | TLS 1.2 `azurerm_storage_account` (RBAC-only, GRS) + Log Analytics 365d | A.8.15, A.8.24 | 10.3.1–10.3.3, 10.5.1 | PR.PS-04, PR.DS-01 |
| **CC-LOG-03** | Real-time critical security alerting | 5 CloudWatch Metric Filters/Alarms -> KMS SNS topic | `azurerm_monitor_action_group` + 3 Activity Log alerts | A.8.16 | 10.4.1, 10.7.2 | DE.AE-02, RS.MA-01 |
| **CC-LOG-04** | Continuous threat & vulnerability detection | `aws_guardduty_detector` (S3 + EBS Malware) + `aws_inspector2_enabler` (EC2/ECR/Lambda) | Optional Defender for Cloud (`KeyVaults`, `StorageAccounts`) | A.8.8, A.8.16, A.5.7 | 6.3.1, 11.3.1, 11.5.2 | DE.CM-01, DE.CM-06, ID.RA-01 |
| **CC-GOV-01** | Configuration recording & inventory | `aws_config_configuration_recorder` + Delivery Channel | Azure Policy evaluation + Resource Group compliance tracking | A.5.9, A.8.9 | 2.2.1, 12.5.1 | ID.AM-01, PR.PS-01 |
| **CC-GOV-02** | Automated baseline compliance & preventive guardrails | 8 `aws_config_config_rule` checks + `aws_s3_account_public_access_block` | Custom `azurerm_policy_set_definition` & RG assignment | A.5.36, A.8.9 | 2.2.1, 11.5.1 | GV.OV-03, DE.CM-09 |
| **CC-GOV-03** | Security posture aggregation | `aws_securityhub_account` (CIS, AWS FSBP, PCI DSS) | Optional `azurerm_security_center_contact` & Defender plans | A.5.36, A.8.16 | 12.1.1 | GV.OC-03, GV.OV-03 |
| **CC-GOV-04** | Governance & classification tagging | Provider `default_tags` + module `locals` | Resource `tags` + Azure Policy tag audit | A.5.9, A.5.12 | 12.5.1 | ID.AM-01, ID.AM-05 |
| **CC-IAM-01** | Password complexity & history | `aws_iam_account_password_policy` (14+ chars, 90d, 24 history) | Enforced at tenant level via Microsoft Entra ID | A.5.17 | 8.3.6, 8.3.7 | PR.AA-03 |
| **CC-IAM-02** | Role separation (Auditor vs Operator) | MFA-enforced `security-auditor` & `breakglass-responder` roles | Custom `azurerm_role_definition` (Auditor & Remediation Operator) | A.5.15, A.8.2 | 7.2.1, 7.2.2, 8.3.1 | PR.AA-05 |
| **CC-IAM-03** | Anti-tampering & escalation guardrails | IAM Permission Boundary denying logging/KMS/boundary tampering | `azurerm_management_lock` (`CanNotDelete`) + `not_actions` | A.8.2, A.8.9 | 7.2.5, 10.3.2 | PR.AA-05, PR.PS-01 |
| **CC-IAM-04** | Passwordless workload identity | Short-lived STS `AssumeRole` trust policies | `azurerm_user_assigned_identity` + `Key Vault Crypto User` | A.5.16, A.5.17 | 8.6.1 | PR.AA-01, PR.AA-02 |
| **CC-IAM-05** | External access exposure discovery | `aws_accessanalyzer_analyzer` (`ACCOUNT`) | Scoped RBAC assignments & Policy auditing | A.5.18, A.8.16 | 7.2.4 | DE.CM-03, PR.AA-05 |
| **CC-NET-01** | Multi-tier CDE network isolation | 3-tier VPC (Public, Private App, Isolated CDE) + locked default SG | 3-tier VNet (`default_outbound_access_enabled = false`) + deny-all NSGs | A.8.20–A.8.22 | 1.2.1, 1.3.1, 1.4.1 | PR.IR-01 |
| **CC-NET-02** | Private backbone & network traffic logging | S3 VPC Gateway Endpoint + KMS-encrypted `aws_flow_log` (`ALL`) | Key Vault `azurerm_private_endpoint` + Private DNS + optional `azurerm_network_watcher_flow_log` (Traffic Analytics) | A.8.15, A.8.20 | 1.4.1, 4.2.1, 10.2.1 | PR.DS-02, DE.CM-01 |

</details>

Each module under `terraform/aws/modules/*` and `terraform/azure/modules/*` also contains a concise `README.md` covering its inputs, outputs, and operational caveats.

---

## 🚦 Shift-Left DevSecOps CI Pipeline

This repository supports **both GitHub Actions and GitLab CI/CD** out of the box with identical security gates:

- **GitHub Actions:** [`.github/workflows/security-ci.yml`](.github/workflows/security-ci.yml) (uploads Checkov SARIF to GitHub Security)
- **GitLab CI/CD:** [`.gitlab-ci.yml`](.gitlab-ci.yml) (publishes Checkov JUnit test reports directly in GitLab Merge Requests across all GitLab tiers)

| Stage | Tool | Compliance Alignment |
|---|---|---|
| Formatting & Schema Validation | `terraform fmt -check`, `terraform validate` | ISO A.8.25, A.8.32 · PCI 6.5.1 · NIST PR.PS-06 |
| Provider Best-Practice Linting | `TFLint` | ISO A.8.25, A.8.28 · PCI 6.2.1 · NIST PR.PS-06 |
| Static IaC Security & Compliance | `Checkov` (SARIF on GitHub / JUnit XML on GitLab) | ISO A.8.25, A.8.29 · PCI 6.3.1 · NIST DE.CM-09 |
| Secret Leak Prevention | `Gitleaks` (full Git history) | ISO A.5.17, A.8.28 · PCI 6.2.4, 8.6.2 · NIST PR.AA-02 |

---

## 📌 Scope & Shared Responsibility

Infrastructure as Code automates **technical** cloud security controls, not full organizational certification. Achieving formal ISO/IEC 27001:2022 or PCI DSS v4.0.1 attestation also requires administrative and operational governance (ISMS policies, risk assessments, quarterly ASV scans, penetration testing, security awareness training, and QSA/auditor review).
