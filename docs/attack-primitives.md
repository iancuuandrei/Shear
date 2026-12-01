# Attack primitives catalog

KubeCut compiles **47 distinct attack & identity-control primitives** across four layers, mapped to **MITRE ATT&CK for Containers** and **Cloud**, across all 8 Kubernetes workload kinds (`Pod`, `Deployment`, `DaemonSet`, `StatefulSet`, `ReplicaSet`, `ReplicationController`, `Job`, `CronJob`). Source definitions live in [`packages/core/src/model/techniques.ts`](../packages/core/src/model/techniques.ts) and [`packages/core/src/engine/compiler.ts`](../packages/core/src/engine/compiler.ts).

## Layer 1 — External Exposure & Identity Attachment

| Edge Kind | MITRE | Severity | Trigger Condition |
|---|---|---|---|
| `EXPOSES_WORKLOAD` | `T1190` | HIGH | `Ingress` backend, Kubernetes Gateway API (`HTTPRoute`/`GRPCRoute`/`TLSRoute`/`TCPRoute`), `LoadBalancer`/`NodePort` `Service`, `externalIPs`, or non-loopback `hostPort` matches workload labels (and no default-deny ingress `NetworkPolicy`) |
| `UNAUTHENTICATED_BINDING` | `T1078` | CRITICAL | `system:unauthenticated` or `system:anonymous` bound to a Role/ClusterRole |
| `AUTHENTICATED_GROUP_BINDING` | `T1078` | HIGH | `system:authenticated` bound to a Role/ClusterRole (inherited by every ServiceAccount) |
| `USES_SERVICE_ACCOUNT` | `T1528` | MEDIUM | Workload mounts default or projected ServiceAccount token (`automountServiceAccountToken !== false`, or explicit `projected.sources[].serviceAccountToken`) |
| `BOUND_TO_ROLE` | `T1078` | MEDIUM | `RoleBinding` or `ClusterRoleBinding` attaches Principal to Role/ClusterRole |
| `AGGREGATES_INTO` | `T1098` | MEDIUM | `ClusterRole.aggregationRule` label selector automatically inherits another `ClusterRole` |

## Layer 2 — Container Escapes & Node Compromise

| Edge Kind | MITRE | Severity | Trigger Condition |
|---|---|---|---|
| `CE_PRIVILEGED` | `T1611` | CRITICAL | Container/initContainer runs with `securityContext.privileged: true` |
| `CE_RUNTIME_SOCKET` | `T1611` | CRITICAL | `hostPath` mounts `docker.sock`, `containerd.sock`, `crio.sock`, or `dockershim.sock` |
| `CE_HOST_PATH_ROOT` | `T1611` | CRITICAL | `hostPath` mounts sensitive host paths (`/`, `/etc`, `/proc`, `/sys`, `/root`, `/var/run`, `/var/log`, `/var/lib/kubelet`, `/var/lib/etcd`) |
| `CE_NSENTER_HOSTPID` | `T1611` | CRITICAL | `hostPID: true` without non-root enforcement or with `SYS_PTRACE`/`SYS_ADMIN` |
| `CE_HOST_IPC` | `T1611` | HIGH | `hostIPC: true` exposes host shared memory (`/dev/shm`) and IPC namespaces across host processes |
| `CE_NET_MITM` | `T1557` | HIGH | `CAP_NET_RAW` or `CAP_NET_ADMIN` (or `hostNetwork` packet capture) enables ARP/DNS spoofing and node traffic interception |
| `SHARE_PS_NAMESPACE` | `T1611` | MEDIUM | `shareProcessNamespace: true` in multi-container pods allows cross-container `/proc` inspection |
| `CE_DANGEROUS_CAPABILITY` | `T1611` | HIGH | Adds `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `DAC_READ_SEARCH`, `BPF`, or `ALL` |
| `CE_HOST_NETWORK_IMDS` | `T1552.005` | HIGH | `hostNetwork: true` exposes host network interfaces, kubelet loopback services, and cloud instance metadata (IMDS) |
| `NODE_IDENTITY_ASSUME` | `T1552.005` | HIGH | `hostPath` mounts node credential paths (`/var/lib/kubelet/pki`, `/etc/kubernetes`) or host-network node identity metadata |
| `NODE_TO_HOSTED_POD` | `T1611` | CRITICAL | Root on a `Node` compromises every workload scheduled on that node |
| `NODE_ROOT_TAKEOVER` | `T1611` | CRITICAL | Node compromise reaches Tier Zero `node-root` |
| `CONTROL_PLANE_TAKEOVER` | `T1611` | CRITICAL | Control-plane node compromise exposes kube-apiserver PKI & etcd (`cluster-admin`) |

## Layer 3 — Kubernetes RBAC, Credentials & Workload Pivots

| Edge Kind | MITRE | Severity | Trigger Condition |
|---|---|---|---|
| `DIRECT_CLUSTER_ADMIN` | `T1078` | CRITICAL | Cluster-scoped wildcard (`*/*/*`) or built-in `cluster-admin` |
| `RBAC_ESCALATE_ROLE` | `T1098` | CRITICAL | `escalate` verb on `clusterroles` |
| `RBAC_BIND_ROLE` | `T1098` | CRITICAL | `bind` verb on `clusterroles` |
| `RBAC_MUTATE_BINDING` | `T1098` | CRITICAL | `create`/`update`/`patch` on `clusterrolebindings` |
| `RBAC_BIND_NAMESPACE_ROLE` | `T1098` | HIGH | `create`/`update`/`patch` on `rolebindings` (combined with `bind` or target role possession) escalates within the namespace |
| `RBAC_AGGREGATION_HIJACK` | `T1098` | CRITICAL | `create`/`update`/`patch` on `clusterroles` when aggregated ClusterRoles exist |
| `TOKEN_REQUEST_CREATE` | `T1528` | CRITICAL | `create` on `serviceaccounts/token` (mints bound JWTs for in-scope SAs) |
| `IMPERSONATE_PRINCIPAL` | `T1078` | CRITICAL | `impersonate` on `serviceaccounts` or scoped `users` |
| `IMPERSONATE_SYSTEM_MASTERS` | `T1078` | CRITICAL | Unscoped `impersonate` on `groups` (covers `system:masters`) or `users` |
| `SECRET_READ_SA_TOKEN` | `T1552.007` | HIGH | `get`/`list`/`watch` on `secrets` reaches static `kubernetes.io/service-account-token` Secrets |
| `SECRET_READ_CLOUD_CREDS` | `T1552.007` | HIGH | `get`/`list`/`watch` on `secrets` reaches cloud credential Secrets |
| `SECRET_EXFIL_CLUSTER` | `T1552.007` | CRITICAL | Cluster-scoped unscoped `get`/`list`/`watch` on all `secrets` (`cluster-secrets` Tier Zero) |
| `POD_EXEC` | `T1609` | HIGH | `create` on `pods/exec` into in-scope workloads |
| `POD_ATTACH_PORTFORWARD` | `T1609` | HIGH | `create` on `pods/attach` into in-scope workloads |
| `POD_PATCH` | `T1610` | HIGH | `update`/`patch` on `pods` allows mutating container images or specs on running pods |
| `POD_EPHEMERAL_CONTAINERS` | `T1609` | HIGH | `update`/`patch` on `pods/ephemeralcontainers` |
| `POD_CREATE_SA_PIVOT` | `T1610` | HIGH | `create` on `pods` launches a pod as any SA in scope (even under PSA `restricted`) |
| `POD_CREATE_PRIVILEGED_ESCAPE` | `T1610` | CRITICAL | `create` on `pods` (or workload controllers) in a namespace without PSA `restricted`/`baseline` |
| `WORKLOAD_CONTROLLER_PATCH` | `T1610` | HIGH | `create`/`update`/`patch` on `deployments`, `daemonsets`, `statefulsets`, `replicasets`, `replicationcontrollers`, `jobs`, or `cronjobs` |
| `NODE_PROXY_RCE` | `T1609` | CRITICAL | `create`/`get`/`update`/`patch` on `nodes/proxy` (raw Kubelet API RCE) |
| `CSR_APPROVE_TAKEOVER` | `T1649` | CRITICAL | Combined `create` on `certificatesigningrequests` + `update`/`patch` on `certificatesigningrequests/approval` |
| `WEBHOOK_HIJACK` | `T1557` | CRITICAL | `create`/`update`/`patch` on `mutatingwebhookconfigurations` or `validatingwebhookconfigurations` |
| `POD_MOUNT_SECRET` | `T1552.007` | MEDIUM | Workload mounts a `Secret` via `volumes`, `env.valueFrom.secretKeyRef`, or `envFrom.secretRef` |

## Layer 4 — Cloud Identity Breakout (AWS IRSA, GKE & Azure Workload Identity)

| Edge Kind | MITRE | Severity | Trigger Condition |
|---|---|---|---|
| `IRSA_ASSUME_CLOUD_ROLE` | `T1550.001` | HIGH | ServiceAccount carries `eks.amazonaws.com/role-arn`, `iam.gke.io/gcp-service-account`, or `azure.workload.identity/client-id` |
| `IRSA_WILDCARD_TRUST` | `T1550.001` | CRITICAL | Cloud IAM OIDC trust policy omits `:sub` or uses wildcard `*` matching ServiceAccounts |
| `CLOUD_IAM_ASSUME_ROLE` | `T1550.001` | HIGH | Cloud IAM policy grants `sts:AssumeRole` to another Cloud IAM role |
| `CLOUD_IAM_ESCALATE` | `T1098` | CRITICAL | Grants any Rhino Security / Bishop Fox AWS IAM privilege escalation action (`iam:Attach/Put{User,Group,Role}Policy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `PassRole`, `UpdateAssumeRolePolicy`, `CreateAccessKey`, `Create/UpdateLoginProfile`, `AddUserToGroup`, `lambda:UpdateFunctionCode`, `ssm:SendCommand/StartSession`, `ec2-instance-connect:SendSSHPublicKey`, `sagemaker:CreatePresignedNotebookInstanceUrl`, `cloudformation:UpdateStack`, `glue:UpdateDevEndpoint`) |
| `CLOUD_ADMIN_TAKEOVER` | `T1078.004` | CRITICAL | Managed `AdministratorAccess` / `IAMFullAccess` or inline `*:*` on `*` (`cloud-admin` Tier Zero) |
