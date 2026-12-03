# Verify namespaced RBAC repairs against Kubernetes

The opt-in differential check starts its own Kubernetes API server and etcd on loopback with temporary credentials and storage. It sends Kubernetes `SubjectAccessReview` requests to that server, checks the same requests through the compiled Shear planner, and terminates the local processes. It does not read your kubeconfig.

Build from the repository root with `npm ci` and `npm run build`. The runner needs Node.js 20+, OpenSSL, and local `etcd` and `kube-apiserver` executables. To reproduce the Linux x86-64 reference run, download the official Kubernetes SIG controller-tools archive, check its SHA-512 digest, and run the script.

```sh
oracle_dir="$(mktemp -d)"
curl -fL https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v1.32.0/envtest-v1.32.0-linux-amd64.tar.gz -o "$oracle_dir/envtest.tgz"
(
  cd "$oracle_dir" || exit 1
  echo '3a9584af30d041c42893d8f7a860aa434976d4aee479cf2e9a50a9e5677dcc83d3012a2146a6feb5b2e95a7b3c6f657ae9c591745981262da8b06e4b61dcdf17  envtest.tgz' | sha512sum -c - &&
    tar -xzf envtest.tgz
) && node scripts/check-rbac-kubernetes.mjs "$oracle_dir/controller-tools/envtest"
```

The reference executables report Kubernetes v1.32.0 and etcd v3.5.16. The upstream release manifest records the archive digest. The script prints the SHA-256 digest of each executable, the number of actual authorization decisions by outcome, and the mismatch count. A disagreement or a failure to observe a policy update exits with an error. [Upstream release](https://github.com/kubernetes-sigs/controller-tools/releases/tag/envtest-v1.32.0) · [Release manifest](https://github.com/kubernetes-sigs/controller-tools/blob/HEAD/envtest-releases.yaml)

The first two stages load the authored example Role and RoleBinding, then the actual YAML produced by the optimizer. Three additional Role variants exercise wildcard verbs, wildcard API groups and resources, empty resource-name restrictions, and additive overlapping rules. Two final stages run the relational repair with two identities sharing a Role and independently compare before/after API decisions for every tested operation outside the forbidden set. Each of the seven stages evaluates 144 requests formed from three service-account identities, two namespaces, four verbs, three API resources and two resource names. For the offline comparison the script supplies no permitted edits and asks whether each individual request can already be forbidden. This tests the named RBAC permission in the supplied scope. An API authorization decision does not establish admission, application availability or completeness of a production inventory.
