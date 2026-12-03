import type { SourceInput } from '../parser/k8sParser.js';

export interface PresetCluster {
  id: string;
  name: string;
  subtitle: string;
  description: string;
  storeFile: string;
  inputs: SourceInput[];
}

const ACME_PROD_EKS_YAML = `# Acme FinTech Production EKS Cluster (Multi-Namespace + AWS IRSA)
apiVersion: v1
kind: Namespace
metadata:
  name: edge
  labels:
    pod-security.kubernetes.io/enforce: baseline
---
apiVersion: v1
kind: Namespace
metadata:
  name: payments
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: Namespace
metadata:
  name: platform-ci
---
apiVersion: v1
kind: Namespace
metadata:
  name: observability
---
apiVersion: v1
kind: Node
metadata:
  name: eks-control-plane-1
  labels:
    node-role.kubernetes.io/control-plane: ""
---
apiVersion: v1
kind: Node
metadata:
  name: eks-worker-prod-1
  annotations:
    kubecut.io/instance-profile-arn: arn:aws:iam::111122223333:role/eks-node-instance-role
---
apiVersion: v1
kind: Node
metadata:
  name: eks-worker-prod-2
---
# --- EDGE NAMESPACE (Internet-Facing Workloads) ---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: edge-gateway-sa
  namespace: edge
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: checkout-api-sa
  namespace: edge
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/eks-checkout-irsa
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: static-docs-sa
  namespace: edge
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: edge-gateway
  namespace: edge
  labels:
    app: edge-gateway
spec:
  template:
    metadata:
      labels:
        app: edge-gateway
    spec:
      nodeName: eks-worker-prod-1
      serviceAccountName: edge-gateway-sa
      containers:
        - name: gateway
          image: acme/edge-gateway:2.14.0
          envFrom:
            - secretRef:
                name: gateway-legacy-token
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: checkout-api
  namespace: edge
  labels:
    app: checkout-api
spec:
  template:
    metadata:
      labels:
        app: checkout-api
    spec:
      nodeName: eks-worker-prod-2
      serviceAccountName: checkout-api-sa
      containers:
        - name: checkout
          image: acme/checkout-api:4.3.1
---
# Hardened negative control: automount disabled + NetworkPolicy default-deny
apiVersion: apps/v1
kind: Deployment
metadata:
  name: static-docs
  namespace: edge
  labels:
    app: static-docs
spec:
  template:
    metadata:
      labels:
        app: static-docs
    spec:
      nodeName: eks-worker-prod-2
      serviceAccountName: static-docs-sa
      automountServiceAccountToken: false
      containers:
        - name: nginx
          image: nginx:1.27-alpine
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-static-docs-ingress
  namespace: edge
spec:
  podSelector:
    matchLabels:
      app: static-docs
  policyTypes:
    - Ingress
---
apiVersion: v1
kind: Service
metadata:
  name: edge-gateway-svc
  namespace: edge
spec:
  type: ClusterIP
  selector:
    app: edge-gateway
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: public-api-ingress
  namespace: edge
spec:
  rules:
    - http:
        paths:
          - path: /api
            backend:
              service:
                name: edge-gateway-svc
---
apiVersion: v1
kind: Service
metadata:
  name: checkout-public-lb
  namespace: edge
spec:
  type: LoadBalancer
  selector:
    app: checkout-api
---
# Legacy static ServiceAccount token mounted in edge-gateway (creates fallback bypass!)
apiVersion: v1
kind: Secret
metadata:
  name: gateway-legacy-token
  namespace: edge
  annotations:
    kubernetes.io/service-account.name: debug-relay-sa
type: kubernetes.io/service-account-token
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: debug-relay-sa
  namespace: edge
---
# --- PLATFORM-CI NAMESPACE (Choke Point Hub) ---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ci-runner-sa
  namespace: platform-ci
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: release-deployer-sa
  namespace: platform-ci
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/eks-release-deployer
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ci-runner
  namespace: platform-ci
  labels:
    app: ci-runner
spec:
  template:
    metadata:
      labels:
        app: ci-runner
    spec:
      nodeName: eks-worker-prod-1
      serviceAccountName: ci-runner-sa
      containers:
        - name: runner
          image: acme/ci-runner:1.9.0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: release-deployer
  namespace: platform-ci
  labels:
    app: release-deployer
spec:
  template:
    metadata:
      labels:
        app: release-deployer
    spec:
      nodeName: eks-worker-prod-1
      serviceAccountName: release-deployer-sa
      containers:
        - name: deployer
          image: acme/deployer:3.2.0
---
# --- PAYMENTS NAMESPACE (Restricted PSA, Sensitive Secrets) ---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ledger-worker-sa
  namespace: payments
---
apiVersion: v1
kind: Secret
metadata:
  name: stripe-live-keys
  namespace: payments
stringData:
  STRIPE_SECRET: placeholder-redacted
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ledger-worker
  namespace: payments
  labels:
    app: ledger-worker
spec:
  template:
    metadata:
      labels:
        app: ledger-worker
    spec:
      nodeName: eks-worker-prod-2
      serviceAccountName: ledger-worker-sa
      containers:
        - name: ledger
          image: acme/ledger:5.0.2
          envFrom:
            - secretRef:
                name: stripe-live-keys
---
# --- OBSERVABILITY NAMESPACE (Container Escape DaemonSet) ---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: fluent-bit-sa
  namespace: observability
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: fluent-bit-collector
  namespace: observability
  labels:
    app: fluent-bit
spec:
  template:
    metadata:
      labels:
        app: fluent-bit
    spec:
      serviceAccountName: fluent-bit-sa
      containers:
        - name: fluent-bit
          image: fluent/fluent-bit:3.1
          volumeMounts:
            - name: containerd-sock
              mountPath: /run/containerd/containerd.sock
      volumes:
        - name: containerd-sock
          hostPath:
            path: /run/containerd/containerd.sock
---
# --- RBAC ROLES & BINDINGS (Multi-Hop Escalation Chains) ---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pod-diagnostics-exec
rules:
  - apiGroups: [""]
    resources: ["pods", "pods/log"]
    verbs: ["get", "list"]
  - apiGroups: [""]
    resources: ["pods/exec"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: edge-can-exec-ci
  namespace: platform-ci
subjects:
  - kind: ServiceAccount
    name: edge-gateway-sa
    namespace: edge
  - kind: ServiceAccount
    name: debug-relay-sa
    namespace: edge
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pod-diagnostics-exec
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ci-token-minter
  namespace: platform-ci
rules:
  - apiGroups: [""]
    resources: ["serviceaccounts/token"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: ci-runner-mint-tokens
  namespace: platform-ci
subjects:
  - kind: ServiceAccount
    name: ci-runner-sa
    namespace: platform-ci
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: ci-token-minter
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: release-rbac-operator
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterrolebindings"]
    verbs: ["get", "list", "create", "patch"]
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: release-deployer-rbac-binding
subjects:
  - kind: ServiceAccount
    name: release-deployer-sa
    namespace: platform-ci
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: release-rbac-operator
---
# Safe read-only Role for ledger-worker (Negative Control)
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ledger-config-reader
  namespace: payments
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: ledger-config-binding
  namespace: payments
subjects:
  - kind: ServiceAccount
    name: ledger-worker-sa
    namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: ledger-config-reader
---
# --- AWS IAM ROLES (Cloud Control Plane Breakout via IRSA + AssumeRole) ---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata:
  name: eks-checkout-irsa
spec:
  provider: aws
  arn: arn:aws:iam::111122223333:role/eks-checkout-irsa
  policies:
    - effect: Allow
      actions: ["s3:GetObject", "dynamodb:Query"]
      resources: ["arn:aws:s3:::acme-checkout/*"]
    - effect: Allow
      actions: ["sts:AssumeRole"]
      resources: ["arn:aws:iam::111122223333:role/eks-platform-infra"]
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata:
  name: eks-platform-infra
spec:
  provider: aws
  arn: arn:aws:iam::111122223333:role/eks-platform-infra
  policies:
    - effect: Allow
      actions: ["iam:AttachRolePolicy", "ec2:DescribeInstances"]
      resources: ["*"]
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata:
  name: eks-release-deployer
spec:
  provider: aws
  arn: arn:aws:iam::111122223333:role/eks-release-deployer
  managedPolicyArns:
    - arn:aws:iam::aws:policy/AdministratorAccess
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata:
  name: eks-node-instance-role
spec:
  provider: aws
  arn: arn:aws:iam::111122223333:role/eks-node-instance-role
  policies:
    - effect: Allow
      actions: ["ecr:GetAuthorizationToken", "s3:ListBucket"]
      resources: ["*"]
`;

const K8S_GOAT_BADPODS_YAML = `# Kubernetes Goat & Bishop Fox BadPods Benchmark Scenario
apiVersion: v1
kind: Namespace
metadata:
  name: goat-apps
---
apiVersion: v1
kind: Namespace
metadata:
  name: goat-system
---
apiVersion: v1
kind: Node
metadata:
  name: goat-control-plane
  labels:
    node-role.kubernetes.io/control-plane: ""
---
apiVersion: v1
kind: Node
metadata:
  name: goat-worker-1
---
# 1. BadPod: Privileged container escape
apiVersion: v1
kind: ServiceAccount
metadata:
  name: build-code-sa
  namespace: goat-apps
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: build-code-deployment
  namespace: goat-apps
  labels:
    app: build-code
spec:
  template:
    metadata:
      labels:
        app: build-code
    spec:
      nodeName: goat-control-plane
      serviceAccountName: build-code-sa
      containers:
        - name: builder
          image: madhuakula/k8s-goat-build-code
          securityContext:
            privileged: true
---
# 2. BadPod: hostPath root mount
apiVersion: v1
kind: ServiceAccount
metadata:
  name: system-monitor-sa
  namespace: goat-apps
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: system-monitor
  namespace: goat-apps
  labels:
    app: system-monitor
spec:
  template:
    metadata:
      labels:
        app: system-monitor
    spec:
      nodeName: goat-worker-1
      serviceAccountName: system-monitor-sa
      containers:
        - name: monitor
          image: madhuakula/k8s-goat-system-monitor
      volumes:
        - name: host-root
          hostPath:
            path: /
---
# 3. BadPod: hostPID + SYS_PTRACE nsenter escape
apiVersion: apps/v1
kind: Deployment
metadata:
  name: debug-agent
  namespace: goat-apps
  labels:
    app: debug-agent
spec:
  template:
    metadata:
      labels:
        app: debug-agent
    spec:
      nodeName: goat-worker-1
      hostPID: true
      serviceAccountName: system-monitor-sa
      containers:
        - name: debugger
          image: busybox:1.36
          securityContext:
            capabilities:
              add: ["SYS_PTRACE"]
---
# 4. Internet-exposed internal-proxy -> secrets read -> static token -> impersonate system:masters
apiVersion: v1
kind: ServiceAccount
metadata:
  name: internal-proxy-sa
  namespace: goat-apps
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: vault-sync-sa
  namespace: goat-apps
---
apiVersion: v1
kind: Secret
metadata:
  name: vault-sync-token
  namespace: goat-apps
  annotations:
    kubernetes.io/service-account.name: vault-sync-sa
type: kubernetes.io/service-account-token
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: internal-proxy
  namespace: goat-apps
  labels:
    app: internal-proxy
spec:
  template:
    metadata:
      labels:
        app: internal-proxy
    spec:
      nodeName: goat-worker-1
      serviceAccountName: internal-proxy-sa
      containers:
        - name: proxy
          image: madhuakula/k8s-goat-internal-proxy
---
apiVersion: v1
kind: Service
metadata:
  name: internal-proxy-svc
  namespace: goat-apps
spec:
  type: NodePort
  selector:
    app: internal-proxy
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-reader-role
  namespace: goat-apps
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: proxy-reads-secrets
  namespace: goat-apps
subjects:
  - kind: ServiceAccount
    name: internal-proxy-sa
    namespace: goat-apps
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: secret-reader-role
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: impersonate-masters-role
rules:
  - apiGroups: [""]
    resources: ["groups"]
    verbs: ["impersonate"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: vault-sync-impersonator
subjects:
  - kind: ServiceAccount
    name: vault-sync-sa
    namespace: goat-apps
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: impersonate-masters-role
---
# 5. Aggregated ClusterRole Hijack + CSR Approval Takeover
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cert-bot-sa
  namespace: goat-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cert-bot
  namespace: goat-system
  labels:
    app: cert-bot
spec:
  template:
    metadata:
      labels:
        app: cert-bot
    spec:
      nodeName: goat-worker-1
      serviceAccountName: cert-bot-sa
      containers:
        - name: cert-bot
          image: acme/cert-bot:1.0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: csr-auto-approver
rules:
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests"]
    verbs: ["create", "get", "list"]
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests/approval"]
    verbs: ["update"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: cert-bot-csr-binding
subjects:
  - kind: ServiceAccount
    name: cert-bot-sa
    namespace: goat-system
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: csr-auto-approver
---
# 6. Aggregated ClusterRole inheritance chain
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: platform-ops-aggregated
aggregationRule:
  clusterRoleSelectors:
    - matchLabels:
        rbac.kubecut.io/aggregate-to-ops: "true"
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ops-webhook-extension
  labels:
    rbac.kubecut.io/aggregate-to-ops: "true"
rules:
  - apiGroups: ["admissionregistration.k8s.io"]
    resources: ["mutatingwebhookconfigurations"]
    verbs: ["get", "create", "patch"]
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ops-dashboard-sa
  namespace: goat-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ops-dashboard
  namespace: goat-system
  labels:
    app: ops-dashboard
spec:
  template:
    metadata:
      labels:
        app: ops-dashboard
    spec:
      nodeName: goat-worker-1
      serviceAccountName: ops-dashboard-sa
      containers:
        - name: ui
          image: acme/ops-ui:2.1
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ops-dashboard-agg-binding
subjects:
  - kind: ServiceAccount
    name: ops-dashboard-sa
    namespace: goat-system
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: platform-ops-aggregated
`;

const HELM_GITOPS_STACK_YAML = `# Real-World Helm / GitOps Operator Stack (ArgoCD + Prometheus + Ingress-NGINX + Velero Backup)
apiVersion: v1
kind: Namespace
metadata:
  name: ingress-nginx
---
apiVersion: v1
kind: Namespace
metadata:
  name: monitoring
---
apiVersion: v1
kind: Namespace
metadata:
  name: argocd
---
apiVersion: v1
kind: Namespace
metadata:
  name: backups
---
apiVersion: v1
kind: Node
metadata:
  name: prod-worker-a
---
# Ingress-NGINX controller exposed publicly + cluster-wide secret watch
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ingress-nginx-sa
  namespace: ingress-nginx
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
  labels:
    app.kubernetes.io/name: ingress-nginx
spec:
  template:
    metadata:
      labels:
        app.kubernetes.io/name: ingress-nginx
    spec:
      nodeName: prod-worker-a
      serviceAccountName: ingress-nginx-sa
      containers:
        - name: controller
          image: registry.k8s.io/ingress-nginx/controller:v1.11.0
---
apiVersion: v1
kind: Service
metadata:
  name: ingress-nginx-lb
  namespace: ingress-nginx
spec:
  type: LoadBalancer
  selector:
    app.kubernetes.io/name: ingress-nginx
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: ingress-nginx-clusterrole
rules:
  - apiGroups: [""]
    resources: ["secrets", "configmaps", "services", "endpoints"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ingress-nginx-binding
subjects:
  - kind: ServiceAccount
    name: ingress-nginx-sa
    namespace: ingress-nginx
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: ingress-nginx-clusterrole
---
# Prometheus with dangerous nodes/proxy left enabled
apiVersion: v1
kind: ServiceAccount
metadata:
  name: prometheus-k8s
  namespace: monitoring
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: prometheus-server
  namespace: monitoring
  labels:
    app: prometheus
spec:
  template:
    metadata:
      labels:
        app: prometheus
    spec:
      nodeName: prod-worker-a
      serviceAccountName: prometheus-k8s
      containers:
        - name: prometheus
          image: prom/prometheus:v2.54.0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: prometheus-scraper
rules:
  - apiGroups: [""]
    resources: ["nodes", "nodes/metrics", "nodes/proxy", "pods", "services"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: prometheus-scraper-binding
subjects:
  - kind: ServiceAccount
    name: prometheus-k8s
    namespace: monitoring
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: prometheus-scraper
---
# ArgoCD Application Controller bound to cluster-admin
apiVersion: v1
kind: ServiceAccount
metadata:
  name: argocd-application-controller
  namespace: argocd
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: argocd-application-controller
  namespace: argocd
  labels:
    app: argocd-controller
spec:
  template:
    metadata:
      labels:
        app: argocd-controller
    spec:
      nodeName: prod-worker-a
      serviceAccountName: argocd-application-controller
      containers:
        - name: controller
          image: quay.io/argoproj/argocd:v2.12.0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: argocd-controller-admin
subjects:
  - kind: ServiceAccount
    name: argocd-application-controller
    namespace: argocd
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
---
# Dev helper group accidentally binds system:authenticated to pods/ephemeralcontainers in monitoring!
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: monitoring-debug-inject
  namespace: monitoring
rules:
  - apiGroups: [""]
    resources: ["pods/ephemeralcontainers"]
    verbs: ["update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: all-auth-can-debug-monitoring
  namespace: monitoring
subjects:
  - kind: Group
    name: system:authenticated
    apiGroup: rbac.authorization.k8s.io
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: monitoring-debug-inject
---
# Velero Backup SA + AWS Wildcard OIDC Trust Policy (any SA in backups namespace!)
apiVersion: v1
kind: ServiceAccount
metadata:
  name: velero-backup-sa
  namespace: backups
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: velero
  namespace: backups
  labels:
    app: velero
spec:
  template:
    metadata:
      labels:
        app: velero
    spec:
      nodeName: prod-worker-a
      serviceAccountName: velero-backup-sa
      containers:
        - name: velero
          image: velero/velero:v1.14.0
---
apiVersion: cloud.kubecut.io/v1
kind: CloudIAMRole
metadata:
  name: velero-cloud-backup-role
spec:
  provider: aws
  arn: arn:aws:iam::999988887777:role/velero-cloud-backup-role
  trustPolicy:
    oidcSubPattern: "system:serviceaccount:backups:*"
    oidcNamespace: "backups"
    oidcServiceAccount: "*"
    wildcardSub: true
  policies:
    - effect: Allow
      actions: ["iam:CreatePolicyVersion", "s3:*"]
      resources: ["*"]
`;

/**
 * Deterministic Enterprise-Scale Cluster Generator (1,000+ nodes, 2,000+ edges)
 * Simulates a large multi-tenant production Kubernetes estate with realistic
 * RBAC topology, shared platform namespaces, IRSA cloud roles, and high-impact choke points.
 */
export function generateEnterpriseClusterYaml(
  namespaceCount = 16,
  servicesPerNs = 10
): SourceInput[] {
  const docs: string[] = [];

  // Control plane + worker nodes
  docs.push(
    `apiVersion: v1\nkind: Node\nmetadata:\n  name: ent-cp-1\n  labels:\n    node-role.kubernetes.io/control-plane: ""`
  );
  for (let n = 1; n <= 8; n++) {
    docs.push(`apiVersion: v1\nkind: Node\nmetadata:\n  name: ent-worker-${n}`);
  }

  // Shared platform hub namespace
  docs.push(`apiVersion: v1\nkind: Namespace\nmetadata:\n  name: platform-ops`);
  docs.push(
    `apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: platform-admin-sa\n  namespace: platform-ops\n  annotations:\n    eks.amazonaws.com/role-arn: arn:aws:iam::444455556666:role/ent-cloud-platform-admin`
  );
  docs.push(
    `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: platform-controller\n  namespace: platform-ops\n  labels:\n    app: platform-controller\nspec:\n  template:\n    metadata:\n      labels:\n        app: platform-controller\n    spec:\n      nodeName: ent-worker-1\n      serviceAccountName: platform-admin-sa\n      containers:\n        - name: ctrl\n          image: ent/platform-ctrl:4.1`
  );
  docs.push(
    `apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: platform-admin-binding\nsubjects:\n  - kind: ServiceAccount\n    name: platform-admin-sa\n    namespace: platform-ops\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin`
  );
  docs.push(
    `apiVersion: cloud.kubecut.io/v1\nkind: CloudIAMRole\nmetadata:\n  name: ent-cloud-platform-admin\nspec:\n  provider: aws\n  arn: arn:aws:iam::444455556666:role/ent-cloud-platform-admin\n  managedPolicyArns:\n    - arn:aws:iam::aws:policy/AdministratorAccess`
  );

  // Shared over-permissive troubleshooting role (major enterprise choke point!)
  docs.push(
    `apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: shared-sre-exec\nrules:\n  - apiGroups: [""]\n    resources: ["pods/exec"]\n    verbs: ["create"]`
  );
  docs.push(
    `apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: readonly-cm\n  namespace: platform-ops\nrules:\n  - apiGroups: [""]\n    resources: ["configmaps"]\n    verbs: ["get", "list"]`
  );

  const sreSubjects: string[] = [];

  for (let nsIdx = 1; nsIdx <= namespaceCount; nsIdx++) {
    const ns = `team-${String(nsIdx).padStart(2, '0')}`;
    const hardened = nsIdx % 3 === 0;
    docs.push(
      `apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ${ns}${hardened ? '\n  labels:\n    pod-security.kubernetes.io/enforce: restricted' : ''}`
    );

    // Team-level shared CI deployer SA
    docs.push(
      `apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ${ns}-deployer\n  namespace: ${ns}`
    );
    docs.push(
      `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: ${ns}-deployer-agent\n  namespace: ${ns}\n  labels:\n    app: ${ns}-deployer\nspec:\n  template:\n    metadata:\n      labels:\n        app: ${ns}-deployer\n    spec:\n      nodeName: ent-worker-${(nsIdx % 8) + 1}\n      serviceAccountName: ${ns}-deployer\n      containers:\n        - name: agent\n          image: ent/deployer:2.0`
    );

    // Every 4th team's deployer was granted SRE exec into platform-ops (choke point!)
    if (nsIdx % 4 === 1) {
      sreSubjects.push(`  - kind: ServiceAccount\n    name: ${ns}-deployer\n    namespace: ${ns}`);
    }

    // Team services
    for (let sIdx = 1; sIdx <= servicesPerNs; sIdx++) {
      const svcName = `svc-${nsIdx}-${sIdx}`;
      const saName = `${svcName}-sa`;
      const isPublic = sIdx === 1 && nsIdx <= 6;
      const isPrivEscape = nsIdx === 2 && sIdx === 2;
      const mountsToken = sIdx % 5 !== 0;

      docs.push(
        `apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ${saName}\n  namespace: ${ns}${!mountsToken ? '\nautomountServiceAccountToken: false' : ''}`
      );
      docs.push(
        `apiVersion: v1\nkind: Secret\nmetadata:\n  name: ${svcName}-cfg\n  namespace: ${ns}\nstringData:\n  DB_PASS: redacted`
      );
      docs.push(
        `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: ${svcName}\n  namespace: ${ns}\n  labels:\n    app: ${svcName}\nspec:\n  template:\n    metadata:\n      labels:\n        app: ${svcName}\n    spec:\n      nodeName: ${isPrivEscape ? 'ent-cp-1' : `ent-worker-${((nsIdx + sIdx) % 8) + 1}`}\n      serviceAccountName: ${saName}\n      containers:\n        - name: app\n          image: ent/${svcName}:1.0${isPrivEscape ? '\n          securityContext:\n            privileged: true' : ''}\n          envFrom:\n            - secretRef:\n                name: ${svcName}-cfg`
      );

      if (isPublic) {
        docs.push(
          `apiVersion: v1\nkind: Service\nmetadata:\n  name: ${svcName}-lb\n  namespace: ${ns}\nspec:\n  type: LoadBalancer\n  selector:\n    app: ${svcName}`
        );
      }

      // Some services can exec into their own team's deployer (creating 5-hop cross-namespace chains!)
      if (sIdx <= 2 && nsIdx % 4 === 1) {
        docs.push(
          `apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: ${svcName}-dev-role\n  namespace: ${ns}\nrules:\n  - apiGroups: [""]\n    resources: ["pods/exec"]\n    verbs: ["create"]\n    resourceNames: ["${ns}-deployer-agent"]`
        );
        docs.push(
          `apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: ${svcName}-dev-rb\n  namespace: ${ns}\nsubjects:\n  - kind: ServiceAccount\n    name: ${saName}\n    namespace: ${ns}\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: ${svcName}-dev-role`
        );
      } else if (sIdx % 3 === 0) {
        docs.push(
          `apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: ${svcName}-read\n  namespace: ${ns}\nrules:\n  - apiGroups: [""]\n    resources: ["configmaps"]\n    verbs: ["get", "list"]`
        );
        docs.push(
          `apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: ${svcName}-read-rb\n  namespace: ${ns}\nsubjects:\n  - kind: ServiceAccount\n    name: ${saName}\n    namespace: ${ns}\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: ${svcName}-read`
        );
      }
    }
  }

  if (sreSubjects.length > 0) {
    docs.push(
      `apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: shared-sre-platform-exec\n  namespace: platform-ops\nsubjects:\n${sreSubjects.join('\n')}\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: shared-sre-exec`
    );
  }

  return [{ filename: 'enterprise-scale-cluster.yaml', content: docs.join('\n---\n') }];
}

export const PRESET_CLUSTERS: PresetCluster[] = [
  {
    id: 'acme-prod-eks',
    name: 'Acme FinTech EKS + AWS IRSA',
    subtitle: 'Multi-namespace prod cluster with toxic combinations, fallback bypass & cloud breakout',
    description:
      'Production-style AWS EKS estate linking public Ingress/LoadBalancer entry points through pods/exec, static SA token secrets, serviceaccounts/token minting, containerd.sock DaemonSet escape, and AWS IRSA role chaining.',
    storeFile: 'stores/acme-prod-eks.rl',
    inputs: [{ filename: 'acme-prod-eks.yaml', content: ACME_PROD_EKS_YAML }],
  },
  {
    id: 'k8s-goat-badpods',
    name: 'Kubernetes Goat & BadPods',
    subtitle: 'Canonical container escapes, CSR approval, impersonation & aggregated ClusterRoles',
    description:
      'Benchmarked escalation patterns from Kubernetes Goat and Bishop Fox BadPods: privileged pods, hostPath /, hostPID + SYS_PTRACE, Secret SA token theft -> system:masters impersonation, CSR forgery, and aggregated ClusterRole webhook hijack.',
    storeFile: 'stores/k8s-goat-badpods.rl',
    inputs: [{ filename: 'k8s-goat-badpods.yaml', content: K8S_GOAT_BADPODS_YAML }],
  },
  {
    id: 'helm-gitops-stack',
    name: 'Helm / GitOps Operator Stack',
    subtitle: 'ArgoCD + Prometheus nodes/proxy + Ingress-NGINX + Wildcard OIDC Trust',
    description:
      'Common real-world misconfigurations when combining ArgoCD, Prometheus, Ingress-NGINX, and Velero: nodes/proxy Kubelet RCE, system:authenticated ephemeral container injection, cluster-wide secrets read, and unpinned AWS OIDC trust.',
    storeFile: 'stores/helm-gitops-stack.rl',
    inputs: [{ filename: 'helm-gitops-stack.yaml', content: HELM_GITOPS_STACK_YAML }],
  },
];
