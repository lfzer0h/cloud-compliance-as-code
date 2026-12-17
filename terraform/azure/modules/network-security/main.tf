# ------------------------------------------------------------------------------
# Segmented Compliance Virtual Network (App, Isolated CDE, Private Endpoints)
# ------------------------------------------------------------------------------
resource "azurerm_virtual_network" "compliance" {
  name                = "vnet-${var.name_prefix}"
  location            = var.location
  resource_group_name = var.resource_group_name
  address_space       = var.vnet_address_space

  tags = merge(var.tags, {
    ControlDomain = "NetworkSecurity"
  })
}

resource "azurerm_subnet" "app" {
  name                            = "snet-app"
  resource_group_name             = var.resource_group_name
  virtual_network_name            = azurerm_virtual_network.compliance.name
  address_prefixes                = [var.app_subnet_prefix]
  default_outbound_access_enabled = false
}

resource "azurerm_subnet" "cde_isolated" {
  name                            = "snet-cde-isolated"
  resource_group_name             = var.resource_group_name
  virtual_network_name            = azurerm_virtual_network.compliance.name
  address_prefixes                = [var.cde_subnet_prefix]
  default_outbound_access_enabled = false
}

resource "azurerm_subnet" "private_endpoints" {
  name                              = "snet-private-endpoints"
  resource_group_name               = var.resource_group_name
  virtual_network_name              = azurerm_virtual_network.compliance.name
  address_prefixes                  = [var.private_endpoint_subnet_cidr]
  private_endpoint_network_policies = "Enabled"
  default_outbound_access_enabled   = false
}

# ------------------------------------------------------------------------------
# Hardened Network Security Groups (Explicit Deny SSH/RDP + Default Deny Inbound)
# ------------------------------------------------------------------------------
resource "azurerm_network_security_group" "app" {
  name                = "nsg-${var.name_prefix}-app"
  location            = var.location
  resource_group_name = var.resource_group_name

  security_rule {
    name                       = "Deny-Internet-SSH"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "Deny-Internet-RDP"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "3389"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "Allow-Authorized-TLS-443"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = var.allowed_https_source_prefix
    destination_address_prefix = var.app_subnet_prefix
  }

  security_rule {
    name                       = "Deny-All-Other-Inbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  tags = merge(var.tags, {
    ControlDomain = "NetworkSecurity"
  })
}

resource "azurerm_network_security_group" "cde_isolated" {
  name                = "nsg-${var.name_prefix}-cde"
  location            = var.location
  resource_group_name = var.resource_group_name

  security_rule {
    name                       = "Deny-All-SSH"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "Deny-All-RDP"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "3389"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "Allow-App-To-CDE-TLS-443"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = var.app_subnet_prefix
    destination_address_prefix = var.cde_subnet_prefix
  }

  security_rule {
    name                       = "Deny-All-Other-Inbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "Deny-CDE-Direct-Internet-Outbound"
    priority                   = 4000
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = var.cde_subnet_prefix
    destination_address_prefix = "Internet"
  }

  tags = merge(var.tags, {
    ControlDomain = "NetworkSecurity"
  })
}

resource "azurerm_network_security_group" "private_endpoints" {
  name                = "nsg-${var.name_prefix}-pe"
  location            = var.location
  resource_group_name = var.resource_group_name

  security_rule {
    name                       = "Allow-VNet-To-PrivateEndpoints-TLS-443"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = var.private_endpoint_subnet_cidr
  }

  security_rule {
    name                       = "Deny-All-Other-Inbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  tags = merge(var.tags, {
    ControlDomain = "NetworkSecurity"
  })
}

resource "azurerm_subnet_network_security_group_association" "app" {
  subnet_id                 = azurerm_subnet.app.id
  network_security_group_id = azurerm_network_security_group.app.id
}

resource "azurerm_subnet_network_security_group_association" "cde_isolated" {
  subnet_id                 = azurerm_subnet.cde_isolated.id
  network_security_group_id = azurerm_network_security_group.cde_isolated.id
}

resource "azurerm_subnet_network_security_group_association" "private_endpoints" {
  subnet_id                 = azurerm_subnet.private_endpoints.id
  network_security_group_id = azurerm_network_security_group.private_endpoints.id
}

# ------------------------------------------------------------------------------
# Private Link Connectivity & Private DNS Zone for Azure Key Vault
# ------------------------------------------------------------------------------
resource "azurerm_private_dns_zone" "key_vault" {
  name                = "privatelink.vaultcore.azure.net"
  resource_group_name = var.resource_group_name

  tags = merge(var.tags, {
    ControlDomain = "NetworkSecurity"
  })
}

resource "azurerm_private_dns_zone_virtual_network_link" "key_vault" {
  name                  = "link-${var.name_prefix}-kv-dns"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.key_vault.name
  virtual_network_id    = azurerm_virtual_network.compliance.id
  registration_enabled  = false

  tags = merge(var.tags, {
    ControlDomain = "NetworkSecurity"
  })
}

resource "azurerm_private_endpoint" "key_vault" {
  name                = "pe-${var.name_prefix}-kv"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = azurerm_subnet.private_endpoints.id

  private_service_connection {
    name                           = "psc-${var.name_prefix}-kv"
    private_connection_resource_id = var.key_vault_id
    subresource_names              = ["vault"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "kv-private-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.key_vault.id]
  }

  tags = merge(var.tags, {
    ControlDomain = "NetworkSecurity"
  })
}

# ------------------------------------------------------------------------------
# Optional Azure Virtual Network Flow Logs & Traffic Analytics (PCI 10.2.1 / ISO A.8.15)
# Requires an existing regional Network Watcher in the subscription (e.g., NetworkWatcherRG).
# ------------------------------------------------------------------------------
resource "azurerm_network_watcher_flow_log" "vnet" {
  count                = var.enable_vnet_flow_logs ? 1 : 0
  name                 = "fl-${var.name_prefix}-vnet"
  network_watcher_name = coalesce(var.network_watcher_name, "NetworkWatcher_${var.location}")
  resource_group_name  = var.network_watcher_resource_group_name
  target_resource_id   = azurerm_virtual_network.compliance.id
  storage_account_id   = var.audit_storage_account_id
  enabled              = true
  version              = 2

  retention_policy {
    enabled = true
    days    = var.flow_log_retention_days
  }

  traffic_analytics {
    enabled               = true
    workspace_id          = var.log_analytics_workspace_guid
    workspace_region      = var.location
    workspace_resource_id = var.log_analytics_workspace_id
    interval_in_minutes   = 10
  }

  tags = merge(var.tags, {
    ControlDomain = "NetworkSecurity"
  })
}
