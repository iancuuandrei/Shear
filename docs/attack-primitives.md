# Attack primitives catalog

**Shear v1.0** compiles **112 distinct MITRE-mapped attack &amp; identity-control primitives** across **13 security layers**, spanning Enterprise IdP (Okta / Microsoft Entra ID SSO, Conditional Access &amp; PIM), Cloud Policy Guardrails (AWS SCP, IAM Permission Boundaries, GCP IAM v2 Deny), all 8 Kubernetes workload kinds, Istio &amp; Cilium L7 service mesh policies, AWS/GCP/Azure Terraform HCL2 &amp; cloud data planes, SBOM/CVE/7-Layer static call graphs, GitHub Actions/Argo CD/Flux supply chains, and 2-Level hierarchical cluster federation. Authoritative definitions live in [`packages/core/src/model/techniques.ts`](../packages/core/src/model/techniques.ts).

## Layer 1 — Exposure (`exposure`, 3 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `EXPOSES_WORKLOAD` | `T1190` | HIGH | Internet Ingress, Kubernetes Gateway API (`HTTPRoute`/`GRPCRoute`/`TLSRoute`/`TCPRoute`), `LoadBalancer`/`NodePort`, `externalIPs`, or non-loopback `hostPort` exposure (suppressed by default-deny `NetworkPolicy`) |
| `UNAUTHENTICATED_BINDING` | `T1078` | CRITICAL | `system:unauthenticated` or `system:anonymous` bound to a Role/ClusterRole |
| `AUTHENTICATED_GROUP_BINDING` | `T1078` | HIGH | `system:authenticated` bound to a Role/ClusterRole (inherited by every ServiceAccount) |

## Layer 2 — Workload & Lateral Execution (`workload`, 8 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `USES_SERVICE_ACCOUNT` | `T1528` | MEDIUM | Mounted default or projected ServiceAccount token (`automountServiceAccountToken !== false`) |
| `SHARE_PS_NAMESPACE` | `T1611` | MEDIUM | Shared Pod process namespace (`shareProcessNamespace: true`) credential access |
| `POD_EXEC` | `T1609` | HIGH | `pods/exec` lateral execution into in-scope workloads |
| `POD_PATCH` | `T1610` | HIGH | `pods` patch/update image swap or spec mutation |
| `POD_ATTACH_PORTFORWARD` | `T1609` | HIGH | `pods/attach` or debug stream lateral pivot |
| `POD_EPHEMERAL_CONTAINERS` | `T1609` | HIGH | `pods/ephemeralcontainers` debug container injection |
| `POD_CREATE_SA_PIVOT` | `T1610` | HIGH | Arbitrary `pods` creation assuming any in-scope ServiceAccount (works even under PSA `restricted`) |
| `WORKLOAD_CONTROLLER_PATCH` | `T1610` | HIGH | `Deployment`, `DaemonSet`, `StatefulSet`, `ReplicaSet`, `ReplicationController`, `Job`, or `CronJob` hijack |

## Layer 3 — Kubernetes RBAC (`rbac`, 13 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `BOUND_TO_ROLE` | `T1078` | MEDIUM | `RoleBinding` or `ClusterRoleBinding` attachment (respects namespace projection) |
| `AGGREGATES_INTO` | `T1098` | MEDIUM | `ClusterRole.aggregationRule` label-selector inheritance |
| `DIRECT_CLUSTER_ADMIN` | `T1078` | CRITICAL | Direct `cluster-admin` or cluster-scoped `*/*/*` wildcard binding |
| `RBAC_ESCALATE_ROLE` | `T1098` | CRITICAL | `escalate` verb on `clusterroles` / `roles` |
| `RBAC_BIND_ROLE` | `T1098` | CRITICAL | `bind` verb on `clusterroles` / `roles` |
| `RBAC_BIND_NAMESPACE_ROLE` | `T1098` | HIGH | Namespace `RoleBinding` create/patch escalation |
| `RBAC_MUTATE_BINDING` | `T1098` | CRITICAL | `create`/`update`/`patch` on `clusterrolebindings` |
| `RBAC_AGGREGATION_HIJACK` | `T1098` | CRITICAL | `create`/`update`/`patch` on `clusterroles` matching an aggregated `ClusterRole` |
| `IMPERSONATE_PRINCIPAL` | `T1078` | CRITICAL | `impersonate` on ServiceAccounts or scoped Users |
| `IMPERSONATE_SYSTEM_MASTERS` | `T1078` | CRITICAL | Unscoped `impersonate` on Groups (covers `system:masters`) or Users |
| `NODE_PROXY_RCE` | `T1609` | CRITICAL | `nodes/proxy` raw Kubelet API RCE |
| `CSR_APPROVE_TAKEOVER` | `T1649` | CRITICAL | Combined CSR creation + `certificatesigningrequests/approval` forgery (`system:masters` cert) |
| `WEBHOOK_HIJACK` | `T1557` | CRITICAL | `MutatingWebhookConfiguration` or `ValidatingWebhookConfiguration` interception |

## Layer 4 — Container Escapes & Node Compromise (`container-escape`, 12 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `CE_PRIVILEGED` | `T1611` | CRITICAL | Container/initContainer runs with `securityContext.privileged: true` |
| `CE_HOST_PATH_ROOT` | `T1611` | CRITICAL | Mounted (`volumeMounts`-verified) sensitive `hostPath` (`/`, `/etc`, `/proc`, `/sys`, `/root`, `/var/run`, `/var/log`, `/var/lib/kubelet`, `/var/lib/etcd`) |
| `CE_RUNTIME_SOCKET` | `T1611` | CRITICAL | Mounted container runtime socket (`docker.sock`, `containerd.sock`, `crio.sock`, `dockershim.sock`) |
| `CE_NSENTER_HOSTPID` | `T1611` | CRITICAL | `hostPID: true` process namespace breakout (`nsenter`) |
| `CE_HOST_IPC` | `T1611` | HIGH | `hostIPC: true` host shared-memory namespace escape |
| `CE_DANGEROUS_CAPABILITY` | `T1611` | HIGH | Adds `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `DAC_READ_SEARCH`, `BPF`, or `ALL` |
| `CE_HOST_NETWORK_IMDS` | `T1552.005` | HIGH | `hostNetwork: true` node-local loopback & cloud IMDS exposure |
| `CE_NET_MITM` | `T1557` | CRITICAL | `hostNetwork` + `CAP_NET_ADMIN`/`CAP_NET_RAW` traffic sniffing & MITM |
| `NODE_TO_HOSTED_POD` | `T1611` | CRITICAL | Host Node root compromises all co-located workloads scheduled on that Node |
| `NODE_ROOT_TAKEOVER` | `T1611` | CRITICAL | Host compromise reaches Tier-Zero `tz:node-root` |
| `CONTROL_PLANE_TAKEOVER` | `T1611` | CRITICAL | Control-plane Node compromise exposes kube-apiserver PKI & etcd (`tz:cluster-admin`) |
| `POD_CREATE_PRIVILEGED_ESCAPE` | `T1610` | CRITICAL | Arbitrary privileged pod creation in namespace lacking PSA `restricted`/`baseline` |

## Layer 5 — Credential & Secret Access (`credential`, 6 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `NODE_IDENTITY_ASSUME` | `T1078` | HIGH | Node Kubelet identity assumption (`system:nodes`) via kubelet PKI or host network |
| `TOKEN_REQUEST_CREATE` | `T1528` | CRITICAL | `serviceaccounts/token` TokenRequest JWT minting |
| `SECRET_READ_SA_TOKEN` | `T1552.007` | HIGH | RBAC read of static `kubernetes.io/service-account-token` Secret |
| `SECRET_READ_CLOUD_CREDS` | `T1552.007` | HIGH | RBAC read of Secret containing static cloud credentials |
| `SECRET_EXFIL_CLUSTER` | `T1552.007` | CRITICAL | Cluster-scoped unscoped `secrets` read (`tz:cluster-secrets`) |
| `POD_MOUNT_SECRET` | `T1552.007` | MEDIUM | Workload Secret mount via `volumes`, `env.valueFrom.secretKeyRef`, or `envFrom` |

## Layer 6 — Multi-Cloud IAM & Control Plane (`cloud`, 16 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `IRSA_ASSUME_CLOUD_ROLE` | `T1550.001` | HIGH | K8s ServiceAccount annotation linking to AWS IRSA, GKE Workload Identity, or Azure Workload Identity |
| `IRSA_WILDCARD_TRUST` | `T1550.001` | CRITICAL | Unpinned wildcard OIDC `sub` or `Principal: "*"` trust policy |
| `CLOUD_IAM_ASSUME_ROLE` | `T1550.001` | HIGH | Cloud IAM role chaining (`sts:AssumeRole` / impersonation) |
| `CLOUD_IAM_ESCALATE` | `T1098` | CRITICAL | 21+ Rhino/Bishop Fox AWS IAM privilege escalation actions (`PassRole`+compute, policy mutation, key creation, SSM, etc.) |
| `CLOUD_ADMIN_TAKEOVER` | `T1078.004` | CRITICAL | AWS `AdministratorAccess`, GCP `roles/owner`/`roles/editor`, Azure `Owner`/`User Access Administrator` (`tz:cloud-admin`) |
| `GCP_GKE_CLUSTER_ADMIN` | `T1078.004` | CRITICAL | GCP `roles/container.admin` / `container.clusterAdmin` → GKE `tz:cluster-admin` |
| `GCP_SA_KEY_CREATE` | `T1098.001` | CRITICAL | GCP `iam.serviceAccountKeyAdmin` / `iam.serviceAccountTokenCreator` escalation |
| `GKE_LEGACY_ABAC_BYPASS` | `T1562.007` | CRITICAL | GKE `enable_legacy_abac = true` authorization bypass |
| `GKE_METADATA_CONCEALMENT_BYPASS` | `T1552.005` | CRITICAL | GKE missing `workload_metadata_config { mode = "GKE_METADATA" }` exposing Node GCE SA |
| `AZURE_AKS_ADMIN_CRED_FETCH` | `T1552.005` | CRITICAL | Azure `Azure Kubernetes Service Cluster Admin Role` (`listClusterAdminCredential`) local admin takeover |
| `AZURE_AKS_RBAC_ADMIN` | `T1078.004` | CRITICAL | Azure `Azure Kubernetes Service RBAC Cluster Admin` role assignment |
| `AKS_RBAC_DISABLED` | `T1562.007` | CRITICAL | AKS `role_based_access_control_enabled = false` or local-accounts-unrestricted exposure |
| `AKS_IMDS_KUBELET_IDENTITY` | `T1552.005` | HIGH | AKS Node IMDS Kubelet Managed Identity theft |
| `CROSS_CLOUD_WIF_ASSUME` | `T1550.001` | HIGH | Cross-cloud Workload Identity Federation pivot (AWS/GitHub → GCP WIF / Azure Entra FIC) |
| `CROSS_CLOUD_WIF_WILDCARD` | `T1550.001` | CRITICAL | Unpinned wildcard GCP WIF `attribute_condition` or Azure Entra flexible FIC trust |
| `EXPOSES_CONTROL_PLANE` | `T1190` | HIGH | Publicly exposed EKS/GKE/AKS Kubernetes API server (`0.0.0.0/0` without authorized networks) |

## Layer 7 — Vulnerability, Runtime Containment & Call Graph (`vulnerability`, 8 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `CVE_EXPLOIT_RCE` | `T1190` | CRITICAL | Exploitable Remote Code Execution CVE on exposed workload |
| `CVE_EXPLOIT_AUTH_BYPASS` | `T1190` | CRITICAL | Exploitable Authentication/Authorization Bypass CVE |
| `CVE_CLUSTER_NETWORK_RCE` | `T1210` | CRITICAL | Cluster-network controller/admission webhook RCE (e.g., `CVE-2025-1974` IngressNightmare `:8443`) |
| `CVE_EXPLOIT_SSRF_IMDS` | `T1552.005` | HIGH | Exploitable SSRF reaching cloud metadata (`169.254.169.254` without IMDSv2 hop limit 1) |
| `CVE_CONTAINER_ESCAPE` | `T1611` | CRITICAL | Kernel or container runtime escape CVE (e.g., `runc` `CVE-2024-21626`, `nf_tables`) |
| `RUNTIME_MAC_BYPASS` | `T1611` | HIGH | Missing Seccomp / AppArmor / UserNS containment guard (`enforce-runtime-mac` virtual patch) |
| `IMAGE_SUPPLY_TO_WORKLOAD` | `T1195.002` | HIGH | Container Registry image deployed onto Kubernetes workload |
| `CVE_CODE_CALL_GATE` | `T1190` | CRITICAL | Serial code-call gate emitted for `CALL_GRAPH_PROVEN` CVEs enabling surgical `code-refactor:` minimal cuts |

## Layer 8 — CI/CD Supply Chain (`supply-chain`, 9 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `GHA_PWN_REQUEST` | `T1195.002` | CRITICAL | GitHub Actions `pull_request_target` checking out untrusted PR head code |
| `GHA_ARTIFACT_POISONING` | `T1195.002` | CRITICAL | GitHub Actions `workflow_run` executing untrusted downloaded artifacts |
| `GHA_SCRIPT_INJECTION` | `T1059.004` | CRITICAL | Untrusted `${{ github.event.* }}` interpolation inside `run:` shell scripts |
| `GHA_UNPINNED_ACTION` | `T1195.002` | HIGH | Third-party GitHub Action referenced by mutable tag/branch instead of full 40-char commit SHA |
| `GHA_OIDC_CLOUD_ROLE` | `T1550.001` | HIGH | GitHub Actions `id-token: write` OIDC federation into Cloud IAM role |
| `GHA_OIDC_WILDCARD_TRUST` | `T1550.001` | CRITICAL | Wildcard `token.actions.githubusercontent.com:sub` cloud trust policy |
| `GHA_REPO_WRITE` | `T1195.002` | HIGH | Workflow with `contents: write` pushing to synced GitOps repository |
| `GHA_IMAGE_PUSH` | `T1195.002` | HIGH | Workflow pushing container images to production OCI registry |
| `GHA_SELF_HOSTED_PR` | `T1195.002` | CRITICAL | Public pull request executing on privileged `self-hosted` runner |

## Layer 9 — GitOps Controllers (`gitops`, 10 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `GITOPS_SYNC_APP` | `T1195.002` | HIGH | Git repository synced by Argo CD `Application` |
| `GITOPS_CLUSTER_SYNC_TAKEOVER` | `T1098` | CRITICAL | Unrestricted Argo CD `AppProject` `clusterResourceWhitelist` (`*/*`) sync |
| `GITOPS_NAMESPACE_SYNC` | `T1610` | HIGH | Namespace-scoped Argo CD workload & credential sync |
| `ARGOCD_PR_GENERATOR` | `T1195.002` | CRITICAL | Argo CD `ApplicationSet` Pull-Request generator injection |
| `ARGOCD_ANON_ADMIN` | `T1078` | CRITICAL | Argo CD `users.anonymous.enabled: true` with privileged default RBAC policy |
| `FLUX_SOURCE_FETCH` | `T1195.002` | MEDIUM | Flux `GitRepository` / `OCIRepository` artifact fetch |
| `FLUX_RECONCILE` | `T1610` | HIGH | Flux `Kustomization` / `HelmRelease` cluster reconciliation |
| `FLUX_DEFAULT_CONTROLLER_ADMIN` | `T1078` | CRITICAL | Flux reconciler omitting `serviceAccountName` (falls back to cluster-admin controller SA) |
| `FLUX_IMPERSONATE_SA` | `T1078` | MEDIUM | Flux reconciler impersonating specified `serviceAccountName` |
| `FLUX_CROSS_NS_REF` | `T1098` | CRITICAL | Flux cross-namespace `sourceRef` / `Kustomization` escalation |

## Layer 10 — Cross-Cluster & Hierarchical Federation (`federation`, 7 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `PORTAL_OUT` | `T1021` | HIGH | Intra-shard entry to outbound boundary portal transit (CloudRole, OCI registry, Git repo, DataAsset) |
| `PORTAL_IN` | `T1078` | CRITICAL | Inbound boundary portal to shard Tier-Zero escalation |
| `PORTAL_BRIDGE` | `T1021` | HIGH | Stepping-stone cluster portal-to-portal transit bridge |
| `GLOBAL_TRUST` | `T1550.001` | CRITICAL | Cross-account / cross-cluster global trust edge |
| `REGION_PORTAL_OUT` | `T1021` | HIGH | Level-2 regional folded entry-to-global-portal summary edge |
| `REGION_PORTAL_IN` | `T1078` | CRITICAL | Level-2 regional folded global-portal-to-cluster-fleet summary edge (carries RFC 4648 base64 `ClusterBitmask`) |
| `REGION_PORTAL_BRIDGE` | `T1021` | HIGH | Level-2 regional folded stepping-stone portal-to-portal bridge |

## Layer 11 — Service Mesh L7 Policies (`mesh`, 6 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `ISTIO_GATEWAY_EXPOSE` | `T1190` | HIGH | Istio `Gateway` + `VirtualService` external internet exposure |
| `ISTIO_AUTHZ_BYPASS` | `T1562.007` | HIGH | Istio `AuthorizationPolicy` wildcard `rules: [{}]` or `PeerAuthentication` `PERMISSIVE` mTLS bypass |
| `ISTIO_SIDECAR_BYPASS` | `T1562.007` | HIGH | `sidecar.istio.io/inject: "false"` or `excludeInboundPorts` bypassing Envoy L7 enforcement |
| `CILIUM_L7_POLICY_BYPASS` | `T1190` | HIGH | Over-permissive Cilium `CNP`/`CCNP` `world` or L7 HTTP wildcard exposure |
| `CILIUM_IMDS_EGRESS` | `T1552.005` | HIGH | Unrestricted Cilium egress permitting `169.254.169.254` cloud metadata access |
| `MESH_L7_EXPOSURE_GATE` | `T1190` | MEDIUM | Service mesh L7 virtual-patch policy gate (`apply-istio-authz` / `apply-cilium-l7-policy`, 0 live RPS disrupted) |

## Layer 12 — Cloud Data Plane (`data`, 4 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `CLOUD_DATA_PUBLIC_EXPOSURE` | `T1530` | CRITICAL | Publicly exposed AWS S3 bucket, GCS bucket (`allUsers`/`allAuthenticatedUsers`), or Azure Storage container |
| `CLOUD_DATA_ACCESS` | `T1530` | HIGH | Cloud principal read/list access to sensitive data store (S3, GCS, BigQuery, Azure Storage) |
| `CLOUD_SECRET_READ` | `T1555` | CRITICAL | Cloud vault / secret manager read (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault) |
| `CLOUD_DATA_EXFILTRATION` | `T1537` | CRITICAL | Tier-Zero cloud data crown jewel exfiltration (`tz:cloud-data`) |

## Layer 13 — Enterprise Identity Plane &amp; Cloud Policy Guardrails (`identity`, 10 primitives)

| Edge Kind | MITRE | Severity | Description |
|---|---|---|---|
| `IDP_NO_MFA_LOGIN` | `T1078.004` | HIGH | Active Okta or Entra ID user lacking phishing-resistant FIDO2/WebAuthn MFA and enforced Conditional Access (suppressed to `IDP_FIDO2_MFA` latent guard when enforced) |
| `IDP_GROUP_MEMBERSHIP` | `T1078.004` | MEDIUM | IdP user membership in privileged Okta or Entra ID group |
| `IDP_APP_ASSIGNMENT` | `T1078.004` | MEDIUM | IdP user or group assigned to federated cloud/GitHub/Kubernetes SSO application |
| `IDP_SSO_ASSUME_CLOUD_ROLE` | `T1550.001` | HIGH | SSO federation from Okta/Entra application directly into AWS IAM Role, GCP Service Account, or Azure Principal |
| `IDP_SSO_GITHUB_ORG_ADMIN` | `T1195.002` | CRITICAL | SSO federation granting GitHub Organization Owner control over synced CI/CD repositories |
| `IDP_SSO_K8S_GROUP` | `T1078` | HIGH | IdP OIDC group claim mapping directly into Kubernetes `ClusterRoleBinding` / `RoleBinding` subject group |
| `IDP_PIM_UNPROTECTED_ELEVATION` | `T1098` | CRITICAL | Microsoft Entra ID PIM eligible privileged role permitting self-activation without MFA and approver sign-off (suppressed to `AZURE_PIM_APPROVAL` latent guard when both are enforced) |
| `IDP_API_TOKEN_LEAK` | `T1528` | CRITICAL | Static unrotated Okta SSWS or Entra API token bypassing interactive FIDO2/WebAuthn MFA &amp; Conditional Access |
| `IDP_SUPER_ADMIN_TAKEOVER` | `T1078.004` | CRITICAL | Standing Okta Super Admin or Entra Global Administrator privilege reaching `tz:cloud-admin` |
| `CLOUD_BOUNDARY_BYPASS` | `T1562.007` | HIGH | AWS Organization SCP exemption (`ArnNotLike` / out-of-scope account), permissive IAM Permission Boundary, or GCP IAM v2 Deny `exceptionPrincipals` bypass |
