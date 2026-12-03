# Shear v1.0 — Provably Least-Privilege Read-Only GCP Onboarding Module
# Grants ZERO write permissions, ZERO Secret Manager payload reads, and ZERO GCS object reads.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.0"
    }
  }
}

variable "project_id" {
  type        = string
  description = "GCP Project ID to audit with Shear's read-only Cloud Asset Inventory collector."
}

variable "role_id" {
  type        = string
  default     = "shear_readonly_auditor"
  description = "Custom IAM role ID for strictly read-only posture collection."
}

variable "service_account_id" {
  type        = string
  default     = "shear-readonly-audit"
  description = "Dedicated read-only GCP Service Account ID."
}

resource "google_project_iam_custom_role" "shear_readonly" {
  project     = var.project_id
  role_id     = var.role_id
  title       = "Shear Read-Only Posture Auditor"
  description = "Strictly read-only Cloud Asset Inventory, IAM Deny Policy, and GKE metadata permissions (0 write permissions)."

  permissions = [
    "cloudasset.assets.searchAllIamPolicies",
    "cloudasset.assets.searchAllResources",
    "iam.denypolicies.get",
    "iam.denypolicies.list",
    "container.clusters.list",
    "container.clusters.get",
    "resourcemanager.projects.get",
    "resourcemanager.projects.getIamPolicy",
  ]
}

resource "google_service_account" "shear_readonly" {
  project      = var.project_id
  account_id   = var.service_account_id
  display_name = "Shear Read-Only Posture Collector"
  description  = "Zero-egress read-only metadata collector for Shear."
}

resource "google_project_iam_member" "shear_readonly_binding" {
  project = var.project_id
  role    = google_project_iam_custom_role.shear_readonly.name
  member  = "serviceAccount:${google_service_account.shear_readonly.email}"
}

output "shear_service_account_email" {
  description = "Read-only GCP Service Account email for Shear collection."
  value       = google_service_account.shear_readonly.email
}

output "shear_custom_role_name" {
  description = "Full resource name of the custom least-privilege read-only IAM role."
  value       = google_project_iam_custom_role.shear_readonly.name
}
