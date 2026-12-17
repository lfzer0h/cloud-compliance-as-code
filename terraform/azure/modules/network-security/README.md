# Azure Module: `network-security`

## Purpose

Provisions a segmented Azure Virtual Network with strict defense-in-depth controls and Private Link isolation:
- **3-Tier Subnet Architecture:** Private Application (`snet-app`), Isolated CDE (`snet-cde-isolated`), and Dedicated Private Endpoints (`snet-private-endpoints`), all with `default_outbound_access_enabled = false` to eliminate implicit internet egress.
- **Hardened Network Security Groups (NSGs):** Attached to every subnet, explicitly denying SSH (TCP 22) and RDP (TCP 3389), permitting only TLS 443 along authorized paths, enforcing default-deny catch-all inbound rules, and blocking direct `Internet` egress from the CDE subnet.
- **Azure Private Endpoint & Private DNS Zone (`privatelink.vaultcore.azure.net`):** Routes all Key Vault cryptographic traffic privately over the Microsoft Azure backbone.
- **Optional Azure Virtual Network Flow Logs & Traffic Analytics (`azurerm_network_watcher_flow_log`):** Captures VNet flow telemetry to the hardened audit Storage Account and Log Analytics Workspace when `enable_vnet_flow_logs = true` (requires an existing regional Network Watcher in `NetworkWatcherRG`).

## Compliance Control Mapping

| Framework | Control / Requirement | How This Module Satisfies It |
|---|---|---|
| **ISO/IEC 27001:2022** | A.8.20 (Networks security), A.8.21, A.8.22 (Segregation of networks) | Separates sensitive CDE workloads, disables implicit internet egress, and isolates PaaS traffic over Private Link. |
| **PCI DSS v4.0.1** | 1.2.1, 1.3.1, 1.3.2, 1.4.1, 4.2.1 | Prohibits direct internet access to/from CDE subnets, blocks public management ports, and enforces TLS 443. |
| **NIST CSF 2.0** | PR.IR-01, PR.DS-02 | Enforces network boundary protection and encrypted private service connectivity. |

## Key Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `key_vault_id` | `string` | — | Compliance Key Vault Resource ID |
| `vnet_address_space` | `list(string)` | — | VNet CIDR space |
| `app_subnet_prefix` | `string` | — | Application subnet CIDR |
| `cde_subnet_prefix` | `string` | — | Isolated CDE subnet CIDR |
| `private_endpoint_subnet_cidr` | `string` | — | Private Endpoints subnet CIDR |
| `allowed_https_source_prefix` | `string` | — | Authorized TLS 443 source CIDR (`*`/`Internet` disallowed) |

## Outputs

| Name | Description |
|---|---|
| `vnet_id` | Segmented compliance Virtual Network ID |
| `app_subnet_id` | Private application subnet ID |
| `cde_subnet_id` | Isolated CDE subnet ID |
| `private_endpoint_subnet_id` | Private Endpoints subnet ID |
| `key_vault_private_endpoint_id` | Key Vault Private Endpoint ID |
| `key_vault_private_dns_zone_id` | Key Vault Private DNS Zone ID |

## Operational Considerations & Limitations

- **VNet Flow Logs:** Azure deprecated NSG Flow Logs in favor of **Azure Virtual Network Flow Logs** (`azurerm_network_watcher_flow_log`), which depend on a subscription-wide regional `NetworkWatcherRG`. Add VNet Flow Logs when deploying into a landing zone with Network Watcher enabled.
- **Public Web Ingress & Management:** Front public HTTP(S) applications with **Azure Application Gateway + WAF v2** (or Azure Front Door), and use **Azure Bastion** for auditable administrative access rather than exposing SSH/RDP.
- **AzureRM v4 Attribute Check:** `default_outbound_access_enabled = false` and `private_endpoint_network_policies = "Enabled"` follow `hashicorp/azurerm ~> 4.x` conventions.
