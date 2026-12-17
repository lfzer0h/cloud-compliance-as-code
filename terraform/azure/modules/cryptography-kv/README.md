# Azure Module: `cryptography-kv`

## Purpose

Provisions a hardened **Azure Key Vault** and an auto-rotating **RSA-4096 Customer-Managed Key (CMK)** enforcing:
- **Azure RBAC Authorization** (`rbac_authorization_enabled = true`) instead of legacy Vault Access Policies.
- **Purge Protection** (`purge_protection_enabled = true`) and **90-day Soft Delete** against accidental or malicious key destruction.
- **Default-Deny Network ACLs** and disabled public network access by default (paired with the Private Endpoint in `network-security`).
- **Automated Key Rotation Policy** (`expire_after = "P1Y"`, automatic rotation `P30D` before expiry).

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.8.24 (Use of cryptography), A.5.15, A.8.13 | Enforces strong RSA-4096/HSM keys, RBAC least privilege, automated rotation, and 90-day recovery protection. |
| **PCI DSS v4.0.1** | 3.5.1, 3.6.1, 3.6.1.1, 3.6.1.2, 3.7.4 | Protects key lifecycle with purge protection, RBAC separation of duties, and automated cryptoperiod rotation. |
| **NIST CSF 2.0** | PR.DS-01, PR.DS-11, PR.AA-05 | Secures data-at-rest keys with strong recovery guarantees and strict network/identity boundaries. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `sku_name` | `string` | `"premium"` | `"premium"` (FIPS 140-2/140-3 HSM-backed `RSA-HSM`) or `"standard"` (software `RSA`) |
| `soft_delete_retention_days` | `number` | `90` | Soft delete recovery window (7–90 days) |
| `public_network_access_enabled` | `bool` | `false` | Disable public endpoint in favor of Private Link |
| `assign_deployer_crypto_officer_role` | `bool` | `true` | Bootstrap Key Vault RBAC for Terraform key management |

## Outputs

| Name | Description |
|---|---|
| `key_vault_id` | Key Vault Resource ID |
| `key_vault_uri` | Key Vault HTTPS URI |
| `cmk_key_id` | Versioned CMK ID |
| `cmk_versionless_key_id` | Versionless CMK ID for auto-rotation consumers |

## Operational Considerations & Limitations

- **Private Network Provisioning:** Creating `azurerm_key_vault_key` requires data-plane access to the Key Vault. When `public_network_access_enabled = false`, run Terraform from a self-hosted runner inside the peered VNet (or temporarily allow the CI egress IP via `allowed_ip_ranges` during initial bootstrap).
- **Purge Protection Permanence:** Once `purge_protection_enabled = true` is set, Azure does not allow disabling it, and deleted vault names remain reserved for `soft_delete_retention_days`.
- **RBAC Propagation:** Newly created Key Vault RBAC assignments can take 30–60 seconds to propagate in Entra ID before data-plane key creation succeeds.
