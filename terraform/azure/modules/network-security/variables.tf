variable "name_prefix" {
  type        = string
  description = "Naming prefix for Azure VNet, NSG, and Private Link resources."
}

variable "resource_group_name" {
  type        = string
  description = "Target Azure Resource Group name."
}

variable "location" {
  type        = string
  description = "Azure region for network security resources."
}

variable "key_vault_id" {
  type        = string
  description = "Resource ID of the compliance Key Vault bound via Private Endpoint."
}

variable "vnet_address_space" {
  type        = list(string)
  description = "CIDR address space for the segmented Virtual Network."
}

variable "app_subnet_prefix" {
  type        = string
  description = "CIDR prefix for the private application tier subnet."
}

variable "cde_subnet_prefix" {
  type        = string
  description = "CIDR prefix for the isolated CDE / sensitive workload subnet."
}

variable "private_endpoint_subnet_cidr" {
  type        = string
  description = "CIDR prefix for the dedicated Private Endpoints subnet."
}

variable "allowed_https_source_prefix" {
  type        = string
  description = "Authorized source CIDR prefix allowed to reach TCP 443 on the application NSG (must not be '*' or 'Internet')."

  validation {
    condition     = !contains(["*", "0.0.0.0/0", "Internet"], var.allowed_https_source_prefix)
    error_message = "allowed_https_source_prefix cannot be '*', '0.0.0.0/0', or 'Internet'; front public traffic with Azure Application Gateway + WAF."
  }
}

variable "enable_vnet_flow_logs" {
  type        = bool
  description = "Enable Azure Virtual Network Flow Logs with Traffic Analytics (requires regional Network Watcher in NetworkWatcherRG)."
  default     = false
}

variable "network_watcher_name" {
  type        = string
  description = "Optional custom Network Watcher name. Defaults to NetworkWatcher_<location> when null."
  default     = null
}

variable "network_watcher_resource_group_name" {
  type        = string
  description = "Resource Group containing the regional Azure Network Watcher."
  default     = "NetworkWatcherRG"
}

variable "audit_storage_account_id" {
  type        = string
  description = "Resource ID of the audit Storage Account storing VNet Flow Logs."
}

variable "log_analytics_workspace_id" {
  type        = string
  description = "Resource ID of the Log Analytics Workspace for Traffic Analytics."
}

variable "log_analytics_workspace_guid" {
  type        = string
  description = "Workspace GUID of the Log Analytics Workspace for Traffic Analytics."
}

variable "flow_log_retention_days" {
  type        = number
  description = "Retention period in days for VNet Flow Logs in Storage (1-365; default 365 for PCI DSS 10.5.1)."
  default     = 365

  validation {
    condition     = var.flow_log_retention_days >= 1 && var.flow_log_retention_days <= 365
    error_message = "flow_log_retention_days must be between 1 and 365."
  }
}

variable "tags" {
  type        = map(string)
  description = "Common compliance tags."
  default     = {}
}
