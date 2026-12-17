# Azure Module: `identity-access`

## Purpose

Implements least-privilege Azure RBAC, passwordless workload authentication, and anti-deletion resource guardrails:
- **Custom Role — Cloud Security Auditor:** Scoped strictly to control-plane read-only security/compliance inspection with zero `data_actions` (cannot read Key Vault secrets or Storage data).
- **Custom Role — Compliance Remediation Operator:** Permits bounded NSG/diagnostic/policy remediation while explicitly excluding RBAC modification and destructive Key Vault/Resource Group deletion.
- **User-Assigned Managed Identity:** Eliminates static client secrets for compliance workloads and binds strictly to `Key Vault Crypto User` (cryptographic operations only, no key administration).
- **CanNotDelete Management Lock:** Prevents accidental or unauthorized removal of the compliance Resource Group.

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.5.15, A.5.16, A.5.18, A.8.2 | Enforces separation of duties, least-privilege custom RBAC, and anti-tampering resource locks. |
| **PCI DSS v4.0.1** | 7.2.1–7.2.5, 8.6.1, 10.3.2 | Eliminates static application credentials via Managed Identity and restricts privileged access to explicit duties. |
| **NIST CSF 2.0** | PR.AA-01, PR.AA-02, PR.AA-05, PR.PS-01 | Implements passwordless workload identity and least-privilege access governance. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `resource_group_id` | `string` | — | Compliance Resource Group ID |
| `key_vault_id` | `string` | — | Key Vault ID for scoped Crypto User assignment |
| `auditor_principal_ids` | `list(string)` | `[]` | Entra ID object IDs granted Auditor role |
| `operator_principal_ids` | `list(string)` | `[]` | Entra ID object IDs granted Operator role |
| `enable_delete_lock` | `bool` | `true` | Apply `CanNotDelete` lock to Resource Group |

## Outputs

| Name | Description |
|---|---|
| `security_auditor_role_definition_id` | Custom Security Auditor role ID |
| `compliance_operator_role_definition_id` | Custom Compliance Operator role ID |
| `workload_identity_id` | Managed Identity resource ID |
| `workload_identity_principal_id` | Managed Identity principal ID |
| `workload_identity_client_id` | Managed Identity client ID |

## Operational Considerations & Limitations

- **Entra ID Conditional Access & MFA:** Password policies, phishing-resistant MFA (PCI DSS 8.4.2), and Privileged Identity Management (PIM) Just-in-Time elevation are tenant-level **Microsoft Entra ID** controls managed via the `azuread` provider or Entra Governance—outside the `azurerm` subscription plane.
- **Destroying Locked Resources:** Before intentionally tearing down a sandbox environment, set `enable_delete_lock = false` and apply, or remove the lock manually prior to `terraform destroy`.
