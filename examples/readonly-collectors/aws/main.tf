# Shear v1.0 — Provably Least-Privilege Read-Only AWS Onboarding Role
# Grants ZERO write actions, ZERO S3 object reads, and ZERO secret value reads.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "trusted_principal_arn" {
  type        = string
  description = "ARN of the security workstation or CI runner principal authorized to assume the Shear read-only audit role."
}

variable "external_id" {
  type        = string
  sensitive   = true
  description = "Unique ExternalId required by sts:AssumeRole to prevent confused-deputy access."
}

variable "role_name" {
  type        = string
  default     = "shear-readonly-audit-role"
  description = "Name of the read-only IAM audit role."
}

data "aws_iam_policy_document" "assume_role" {
  statement {
    sid     = "ShearReadOnlyAssumeWithExternalId"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.trusted_principal_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

data "aws_iam_policy_document" "readonly_metadata" {
  statement {
    sid    = "ReadOnlyIamAuthorizationDetails"
    effect = "Allow"
    actions = [
      "iam:GetAccountAuthorizationDetails",
      "iam:GetRole",
      "iam:ListRoles",
      "iam:ListAttachedRolePolicies",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ReadOnlyOrganizationsScpMetadata"
    effect = "Allow"
    actions = [
      "organizations:ListPolicies",
      "organizations:DescribePolicy",
      "organizations:ListTargetsForPolicy",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ReadOnlyIdentityCenterSsoMetadata"
    effect = "Allow"
    actions = [
      "sso:ListInstances",
      "sso:ListPermissionSets",
      "sso:DescribePermissionSet",
      "sso:ListAccountAssignments",
      "sso:ListAccountsForProvisionedPermissionSet",
      "sso:ListManagedPoliciesInPermissionSet",
      "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
      "sso:GetInlinePolicyForPermissionSet",
      "identitystore:ListUsers",
      "identitystore:ListGroups",
      "identitystore:ListGroupMemberships",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ReadOnlyEksClusterMetadata"
    effect = "Allow"
    actions = [
      "eks:ListClusters",
      "eks:DescribeCluster",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ReadOnlyS3PostureMetadataOnly"
    effect = "Allow"
    actions = [
      "s3:ListAllMyBuckets",
      "s3:GetBucketPolicy",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketAcl",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role" "shear_readonly" {
  name                 = var.role_name
  description          = "Shear zero-egress read-only metadata audit role (0 write actions, 0 data-plane reads)"
  assume_role_policy   = data.aws_iam_policy_document.assume_role.json
  max_session_duration = 3600

  tags = {
    ManagedBy = "shear"
    Access    = "read-only"
  }
}

resource "aws_iam_role_policy" "shear_readonly_policy" {
  name   = "shear-readonly-metadata-policy"
  role   = aws_iam_role.shear_readonly.id
  policy = data.aws_iam_policy_document.readonly_metadata.json
}

output "shear_audit_role_arn" {
  description = "Role ARN to supply to Shear multi-account read-only collector."
  value       = aws_iam_role.shear_readonly.arn
}
