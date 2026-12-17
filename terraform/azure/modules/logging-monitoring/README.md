# Azure Module: `logging-monitoring`

## Purpose

Implements centralized audit logging, long-term archival, and security alerting on Azure:
- **Log Analytics Workspace** with 365-day retention (PCI DSS v4.0.1 Req. 10.5.1).
- **Hardened Audit Archive Storage Account** (`GRS` geo-redundancy, `TLS1_2`, `https_traffic_only_enabled = true`, `shared_access_key_enabled = false`, `public_network_access_enabled = false`, blob versioning, 90-day soft delete, default-deny firewall).
- **Key Vault Diagnostic Settings** streaming `AuditEvent`, `AzurePolicyEvaluationDetails`, and `AllMetrics` to both Log Analytics and the archive Storage Account.
- **Azure Monitor Action Group & Activity Log Alerts** detecting Key Vault deletions, NSG modifications, and Azure Policy assignment removals.

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.8.15 (Logging), A.8.16 (Monitoring activities), A.8.24 | Centralizes audit telemetry, encrypts log transit (`TLS1_2`) and storage, and triggers alerts on security-critical changes. |
| **PCI DSS v4.0.1** | 10.2.1, 10.3.1–10.3.4, 10.4.1, 10.5.1 | Retains logs for >= 365 days, disables shared storage keys in favor of Entra ID RBAC, and monitors critical control changes. |
| **NIST CSF 2.0** | PR.PS-04, DE.CM-09, DE.AE-02, RS.MA-01 | Protects audit log stores and delivers actionable alerts to SOC responders. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `key_vault_id` | `string` | — | Target Key Vault ID for diagnostic settings |
| `log_retention_days` | `number` | `365` | Log Analytics retention period (365–730 days) |
| `alert_email_address` | `string` | `null` | Optional SOC alert email receiver |

## Outputs

| Name | Description |
|---|---|
| `log_analytics_workspace_id` | Log Analytics Workspace ID |
| `audit_storage_account_id` | Hardened audit archive Storage Account ID |
| `audit_storage_account_name` | Audit archive Storage Account name |
| `action_group_id` | Azure Monitor Action Group ID |

## Operational Considerations & Limitations

- **Storage Account Diagnostic Sink with `shared_access_key_enabled = false`:** Verify that Azure Monitor Diagnostic Settings supports Managed Identity / Entra ID delivery for your target region and resource types; if an older service requires SAS/key fallback for archive sinks, stream solely to Log Analytics (with Log Analytics Archive tier) or evaluate Azure Storage immutability containers.
- **AzureRM v4 Provider Syntax:** Uses `https_traffic_only_enabled` and `enabled_metric` (updated in `hashicorp/azurerm ~> 4.x`).
- **SIEM Integration:** For enterprise SOC correlation, connect the Log Analytics Workspace to **Microsoft Sentinel** or export via Event Hub.
