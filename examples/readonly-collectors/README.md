# Shear v1.0 — 2-Minute Zero-Egress Read-Only Enterprise Onboarding

Shear runs **100% locally inside your own security boundary** (laptop, bastion, or private CI runner) with **zero SaaS egress**, **zero database servers**, and **zero write permissions**.

Each cloud provider lives in its own standalone Terraform module directory (`aws/`, `gcp/`, `azure/`) so `terraform init` works cleanly with zero conflicting `required_providers` blocks. Every module grants **strictly control-plane metadata read permissions only**:
- **0 write / mutate / delete permissions**
- **0 data-plane secret or object reads** (no `s3:GetObject`, no `secretsmanager:GetSecretValue`, no `secretmanager.versions.access`, no Key Vault secret reads)
- **0 admin wildcards** (`*` actions are prohibited)
- **Kubernetes Secrets are automatically redacted** during live collection (only metadata keys, `type`, and annotations are kept)

---

## 1. AWS Multi-Account Onboarding ([`aws/main.tf`](aws/main.tf))

Deploy `aws/main.tf` in each target AWS account (or via StackSets). By default it creates `shear-readonly-audit-role` pinned with your unique `ExternalId`:

```bash
cd examples/readonly-collectors/aws
terraform init
terraform apply \
  -var="trusted_principal_arn=arn:aws:iam::999988887777:role/secops-runner" \
  -var="external_id=shear-prod-audit-2026"
```

Permissions granted (strictly read/list/describe metadata):
- **IAM:** `iam:GetAccountAuthorizationDetails`, `iam:GetRole`, `iam:ListRoles`, `iam:ListAttachedRolePolicies`, `iam:GetPolicy`, `iam:GetPolicyVersion`
- **Organizations (SCPs):** `organizations:ListPolicies`, `organizations:DescribePolicy`, `organizations:ListTargetsForPolicy`
- **IAM Identity Center (AWS SSO):** `sso:ListInstances`, `sso:ListPermissionSets`, `sso:DescribePermissionSet`, `sso:ListAccountAssignments`, `sso:ListAccountsForProvisionedPermissionSet`, `sso:ListManagedPoliciesInPermissionSet`, `sso:ListCustomerManagedPolicyReferencesInPermissionSet`, `sso:GetInlinePolicyForPermissionSet`, `identitystore:ListUsers`, `identitystore:ListGroups`, `identitystore:ListGroupMemberships`
- **EKS & S3 Posture:** `eks:ListClusters`, `eks:DescribeCluster`, `s3:ListAllMyBuckets`, `s3:GetBucketPolicy`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketAcl`

## 2. GCP Project Onboarding ([`gcp/main.tf`](gcp/main.tf))

Deploy `gcp/main.tf` per project (or lift the same 8 permissions to an Organization custom role):

```bash
cd examples/readonly-collectors/gcp
terraform init
terraform apply -var="project_id=acme-prod-gcp"
```

Permissions granted: `cloudasset.assets.searchAllIamPolicies`, `cloudasset.assets.searchAllResources`, `iam.denypolicies.get`/`list`, `container.clusters.list`/`get`, and `resourcemanager.projects.get`/`getIamPolicy`.

## 3. Azure Subscription & Entra ID Onboarding ([`azure/main.tf`](azure/main.tf))

Deploy `azure/main.tf` per subscription for your Entra ID collector identity:

```bash
cd examples/readonly-collectors/azure
terraform init
terraform apply \
  -var="subscription_id=00000000-0000-0000-0000-000000000000" \
  -var="principal_object_id=<entra-service-principal-object-id>"
```

For optional Entra ID SSO / Conditional Access / PIM auditing, grant these read-only Microsoft Graph application permissions:
- `User.Read.All`
- `Group.Read.All`
- `Application.Read.All`
- `Policy.Read.All`
- `RoleManagement.Read.Directory`

## 4. Run Zero-Egress Live Collection & Continuous Drift Watch

```bash
# Offline zero-network replay smoke test across all 6 providers (~20 ms):
node packages/cli/dist/index.js collect \
  --replay-fixtures examples/live-collector-fixtures/default --out acme-live.rl --audit

# Live AWS multi-account polling matching aws/main.tf role_name + external_id:
node packages/cli/dist/index.js collect \
  --aws --aws-accounts 111122223333,444455556666 \
  --aws-role-name shear-readonly-audit-role \
  --aws-external-id shear-prod-audit-2026 --audit

# Deterministic 3-epoch drift watch + bitemporal .rl ledger:
node packages/cli/dist/index.js watch \
  --replay-sequence examples/live-collector-fixtures/watch-sequence \
  --ledger live-drift.rl --iterations 3

# Pinpoint exact regression epoch & precursor M* decay:
node packages/cli/dist/index.js bisect live-drift.rl --mode path --surgical-revert
```
