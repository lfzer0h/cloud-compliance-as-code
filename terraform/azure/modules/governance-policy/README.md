# Azure Module: `governance-policy`

## Purpose

Implements preventive and detective cloud governance using **Azure Policy** and optional **Microsoft Defender for Cloud**:
- **Custom Azure Policy Definitions** enforcing HTTPS-only Storage Accounts (`deny`), TLS 1.2 minimum (`deny`), Key Vault Purge Protection (`deny`), and mandatory compliance tags (`audit`).
- **Multi-Framework Policy Initiative (`azurerm_policy_set_definition`)** bundling the common controls and assigning them to the compliance Resource Group.
- **Optional Microsoft Defender for Cloud** security contact and Standard protection plans for Key Vaults and Storage Accounts.

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.5.1, A.5.9, A.5.36, A.8.9, A.8.24 | Prevents non-compliant configurations at deployment time (`deny`) and continuously audits asset tagging. |
| **PCI DSS v4.0.1** | 2.2.1, 3.6.1.2, 4.2.1, 11.5.1, 12.5.1 | Enforces TLS 1.2+, Key Vault protection, and configuration compliance across cloud resources. |
| **NIST CSF 2.0** | GV.OC-03, GV.OV-03, ID.AM-01, PR.PS-01 | Establishes automated policy-as-code governance and continuous posture oversight. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `resource_group_id` | `string` | — | Target Resource Group ID |
| `required_tag_names` | `list(string)` | `["Environment", "DataClassification", "ComplianceFrameworks"]` | Mandatory compliance tags audited |
| `policy_enforcement_mode` | `bool` | `true` | `true` enforces Deny effects; `false` evaluates in audit-only mode |
| `enable_defender_for_cloud` | `bool` | `false` | Optional subscription-level Defender for Cloud enablement |

## Outputs

| Name | Description |
|---|---|
| `policy_initiative_id` | Custom Policy Set Definition ID |
| `policy_assignment_id` | Resource Group Policy Assignment ID |
| `custom_policy_definition_ids` | Map of custom Policy Definition IDs |

## Operational Considerations & Limitations

- **Built-in Regulatory Initiatives:** At enterprise Management Group scale, pair this custom preventive initiative with Microsoft's built-in Regulatory Compliance initiatives (*ISO 27001*, *PCI DSS v4*, *NIST SP 800-53 Rev. 5*) for full auditor dashboards in Defender for Cloud.
- **Policy Name Length Limit:** Azure Policy assignment names are capped at 24 characters at Resource Group scope (`pa-<prefix>-comp` enforces this limit).
- **Defender for Cloud Permissions:** Enabling `enable_defender_for_cloud = true` modifies subscription-wide billing plans and requires Subscription `Owner` or `Security Admin` privileges.
