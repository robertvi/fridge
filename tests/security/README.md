# FRIDGE post-deploy security checks

Checks, after a deployment, that the isolated cluster's controls do what the design says: job pods can only reach what
they need, Pod Security admission and RBAC are in place, every FRIDGE namespace is under Cilium policy, and the FRIDGE
API enforces its bucket rules. Run it after `pulumi up`, after upgrades and after policy changes.

It is safe to run on a live cluster. It creates a few unprivileged probe pods (in the job namespace and in a temporary
namespace, `fridge-security-check-open`) and deletes them at the end. Admission checks are server-side dry runs. It never
changes a policy, and it never prints secret values. The API checks upload one small file to `ingress` and delete it.

## Requirements

- `kubectl` with a kubeconfig for the **isolated** cluster, with cluster-admin rights (to create the probe pods, impersonate
  service accounts and read the Cilium agent).
- Python 3.10+ and pytest.
- A probe image the cluster can pull, with `sh`, `nc` and `nslookup` (default `busybox:1.37`; on clusters that pull
  through Harbor, pass the mirrored name with `--probe-image`).

## Run

```console
cd tests/security
python3 -m venv .venv && .venv/bin/pip install -q pytest
export FRIDGE_API_USER=... FRIDGE_API_PASSWORD=...   # optional: the API checks are skipped without them
.venv/bin/pytest --k8s-env k3s
```

Options (`pytest --help`, under "FRIDGE security checks"): `--kubeconfig`, `--context`, `--k8s-env k3s|dawn|zenith|aks`,
`--probe-image`, `--keep` (leave the probe pods running), `--default-deny` (a clusterwide Cilium default deny is applied),
`--expect-lockdown` (the hosting admins' network lockdown is done), `--api-url`, `--results-json FILE`.

Run a single group with pytest's own selection, e.g. `pytest test_network.py -k nodes`.

## Reading the results

Each check is a row with an expected and an actual value. The table at the end lists every row:

| Verdict | Meaning |
|---|---|
| ok | the control behaves as designed |
| FINDING | behaves as expected, but the expected behaviour is a known, accepted weakness. Reported, never fails |
| UNEXPECTED | doesn't match the expectation. The pytest test that recorded it fails, so the run exits non-zero |
| INFO | context for reading the rest (versions, settings). Never fails |

A network BLOCK means no TCP connection: either dropped by policy or nothing listening.

## What it checks

| File | Group | Checks |
|---|---|---|
| `test_network.py` | network-job | From a job pod (job namespace, `argo-workflow` service account): S3 and its DNS name allowed; internet by IP and DNS, other cluster names, pod-to-pod without the DDP label blocked |
| | network-nodes | Every node's host services (ssh, kubelet, Hubble, etcd on servers) and every NodePort blocked from a job pod; the API server port allowed on k3s server nodes (fridge#351) |
| | network-services | Every TCP Service in the cluster from a job pod: only the API server, cluster DNS and SeaweedFS S3 connect |
| | network-open | From a namespace with no FRIDGE policy: internet (blocked only with a default deny or the network lockdown), into the job namespace, S3 |
| `test_admission.py` | admission | Restricted Pod Security Standard enforced in the job namespace: privileged, root, hostNetwork, hostPath, added capabilities and missing securityContext rejected |
| `test_rbac.py` | rbac | The job pods' service accounts can't read Secrets, list or create pods, or create workflows |
| `test_policy_coverage.py` | coverage | Every pod in the FRIDGE namespaces has Cilium policy enforcement both ways; other namespaces with gaps are findings |
| `test_api.py` | api | FRIDGE API: no or wrong credentials rejected, ingress write-only, no direct writes to egress |
| `test_info.py` | info | Kubernetes and Cilium versions, host firewall, audit mode, clusterwide policies |

Tested so far only on a single-node k3s isolated cluster. Expectations for AKS, Dawn and Zenith follow the policies in
`infra/fridge/isolated-cluster/k8s/cilium/` but haven't been run there.
