# Shear v1.0 — Provably Least-Privilege Read-Only Azure Onboarding Module
# Grants ZERO write/delete/action permissions and ZERO Key Vault / Storage data-plane reads.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 3.80"
    }
  }
}

variable "subscription_id" {
  type        = string
  description = "Azure Subscription ID to audit via Resource Graph."
}

variable "principal_object_id" {
  type        = string
  description = "Object ID of the Entra ID Service Principal or Managed Identity running Shear."
}

locals {
  subscription_scope = "/subscriptions/${var.subscription_id}"
}

resource "azurerm_role_definition" "shear_readonly" {
  name        = "Shear Read-Only Posture Auditor"
  scope       = local.subscription_scope
  description = "Strictly read-only ARM & Resource Graph metadata permissions (0 write, 0 delete, 0 data-plane reads)."

  permissions {
    actions = [
      "Microsoft.Resources/subscriptions/resourceGroups/read",
      "Microsoft.Authorization/roleAssignments/read",
      "Microsoft.Authorization/roleDefinitions/read",
      "Microsoft.ContainerService/managedClusters/read",
      "Microsoft.ManagedIdentity/userAssignedIdentities/read",
      "Microsoft.KeyVault/vaults/read",
      "Microsoft.Storage/storageAccounts/read",
      "Microsoft.ResourceGraph/operations/read",
    ]
    not_actions      = []
    data_actions     = []
    not_data_actions = []
  }

  assignable_scopes = [local.subscription_scope]
}

resource "azurerm_role_assignment" "shear_readonly_binding" {
  scope              = local.subscription_scope
  role_definition_id = azurerm_role_definition.shear_readonly.role_definition_resource_id
  principal_id       = var.principal_object_id
}

output "shear_role_definition_id" {
  description = "ID of the custom strictly read-only Azure RBAC role definition."
  value       = azurerm_role_definition.shear_readonly.role_definition_resource_id
}
