# FRIDGE post-deploy security checks

Checks, after a deployment, that the isolated cluster's controls do what the design says: job pods can only reach what
they need, Pod Security admission and RBAC are in place, every FRIDGE namespace is under Cilium policy, and the FRIDGE
API enforces its bucket rules. Run it after `pulumi up`, after upgrades and after policy changes.

It is safe to run on a live cluster. It creates a few unprivileged probe pods (in the job namespace and in a temporary
namespace, `fridge-security-check-open`) and deletes them at the end. With `--expect-lockdown` it also runs one
host-network probe per node, in a second temporary namespace (`fridge-security-check-host`, Pod Security level
`privileged`, because restricted and baseline refuse `hostNetwork`). These probes still run as non-root with no
capabilities. With `--node-checks` it also runs one privileged pod per node, in a third temporary namespace
(`fridge-security-check-node`), with the node's root filesystem mounted read-only. These pods only read mount, block
device and k3s settings, and never print file contents. They're opt-in because a privileged pod is a bigger step on a
live TRE. Admission checks are server-side dry runs. It never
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
.venv/bin/python run_checks.py --k8s-env k3s
```

`run_checks.py` is plain pytest with this folder added to the command line, so it takes the same options and works
from any directory. If you call pytest yourself, name the folder (`pytest . --k8s-env k3s`): see the note below.

Options (`run_checks.py --help`, under "FRIDGE security checks"): `--kubeconfig FILE`, `--context`, `--k8s-env k3s|dawn|zenith|aks`,
`--probe-image`, `--keep` (leave the probe pods running), `--default-deny` (a clusterwide Cilium default deny is applied),
`--expect-lockdown` (the hosting admins' network lockdown is done), `--harbor HOST[:PORT]` (the registry the nodes may
still reach after the lockdown), `--node-checks` (check each node's storage), `--expect-node-encryption` (with
`--node-checks`: the nodes keep k3s state on encrypted disks, e.g. LUKS on Condenser), `--api-url`,
`--results-json FILE`.

Note for plain pytest: pytest scans the command line before it loads this folder's `conftest.py`, where these options
are defined. If no test path is given and a file option's separate value is an existing file outside this folder
(`--results-json /tmp/old.json`, `--kubeconfig ~/.kube/config`), pytest takes that file as the tests to run. It then
never loads the FRIDGE options and rejects them all ("unrecognized arguments"). Naming the folder or a test file avoids
it, and so does `--option=value`. `run_checks.py` always names the folder.

## When to run it

1. After the TRE admins deploy FRIDGE, before the lockdown: without `--expect-lockdown`. This checks FRIDGE's own
   controls. Internet access from the open namespace (O1) is reported as a finding, because the cluster isn't isolated
   yet.
2. After the hosting admins' lockdown: with `--expect-lockdown --harbor <registry>`. This adds the `network-host` group,
   which checks the lockdown from each node's own network. Cilium's pod policies don't apply there, so a BLOCK comes
   from the lockdown itself. After the lockdown the cluster can only pull through the registry, so pass a mirrored
   `--probe-image` (best to use the same one for both runs).

Run a single group with pytest's own selection, e.g. `run_checks.py test_network.py -k nodes`.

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
| | network-host | With `--expect-lockdown` only. From each node's own network: internet by IP and direct DNS blocked; the registry (`--harbor`) reachable; external names resolving through the node's resolver are a finding (DNS as an exfiltration channel) |
| `test_admission.py` | admission | Restricted Pod Security Standard enforced in the job namespace: privileged, root, hostNetwork, hostPath, added capabilities and missing securityContext rejected |
| `test_rbac.py` | rbac | The job pods' service accounts can't read Secrets, list or create pods, or create workflows |
| `test_policy_coverage.py` | coverage | Every pod in the FRIDGE namespaces has a Cilium endpoint and policy enforcement both ways; other namespaces with gaps are findings |
| `test_api.py` | api | FRIDGE API: no or wrong credentials rejected, ingress write-only, no direct writes to egress |
| `test_storage.py` | storage | Every PVC in the FRIDGE namespaces is on an encrypted storage class (Longhorn `encrypted`, an Azure disk encryption set). On the k3s target, local-path is a finding |
| | node-storage | With `--node-checks`. On each node: `/var/lib/rancher`, `/etc/rancher` and the etcd directory on a dm-crypt device; swap off or encrypted; no unlock key in `/etc/crypttab`; k3s secrets encryption on. With `--expect-node-encryption` these fail, otherwise they're findings. `/var/lib/kubelet` (emptyDir scratch) and `/var/log/pods` on unencrypted disk are always findings |
| `test_info.py` | info | Kubernetes and Cilium versions, host firewall, audit mode, clusterwide policies |

Tested so far only on a single-node k3s isolated cluster. Expectations for AKS, Dawn and Zenith follow the policies in
`infra/fridge/isolated-cluster/k8s/cilium/` but haven't been run there.
