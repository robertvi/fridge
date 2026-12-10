"""Encryption at rest: the volumes FRIDGE stores data on, and (with --node-checks) where each node keeps its secrets.

The storage group needs only kubectl. The node-storage group needs --node-checks: it reads each node's mounts and
block devices through a privileged pod (fridgecheck/node.py), and never prints file contents.
"""

import pytest

from fridgecheck.fridge import FRIDGE_NAMESPACES
from fridgecheck.node import CRYPTTAB_KEYS, SECRETS_ENCRYPTION, STORAGE_OF, SWAP
from fridgecheck.results import assert_none_unexpected

DEFAULT_SC_ANNOTATION = "storageclass.kubernetes.io/is-default-class"

# Node paths and what's kept there. "core" paths hold the cluster's secrets: with --expect-node-encryption they must be
# encrypted. "scratch" paths are a known gap in the current designs (FRIDGE and TREu leave them on the root disk):
# reported as findings when they're not encrypted, never failed.
NODE_PATHS = [
    ("/var/lib/rancher", "core", False, "k3s state, etcd, images"),
    ("/etc/rancher", "core", False, "k3s config, token"),
    ("/var/lib/rancher/k3s/server/db", "core", True, "k3s datastore, snapshots"),
    ("/var/lib/kubelet", "scratch", False, "emptyDir scratch"),
    ("/var/log/pods", "scratch", False, "container logs"),
]
CORE_NOTE = (
    "anyone who can read this node's disk offline (e.g. the hosting platform's storage admins, or a copied snapshot) "
    "can read the cluster's secrets, including the Longhorn volume key"
)
SCRATCH_NOTE = (
    "job scratch data and logs land on unencrypted disk. Move the kubelet root dir and pod logs onto the encrypted "
    "volume, or keep job scratch in memory-backed emptyDir"
)


def _sc_encryption(sc: dict) -> tuple[str, str]:
    """('yes' | 'no' | 'unknown', how) for a StorageClass."""
    prov = sc.get("provisioner", "")
    params = sc.get("parameters") or {}
    if prov == "driver.longhorn.io":
        if params.get("encrypted") == "true":
            secret = params.get("csi.storage.k8s.io/provisioner-secret-name", "")
            return "yes", "Longhorn, encrypted, " + ("a key per volume" if "${" in secret else "one shared key")
        return "no", "Longhorn, not encrypted"
    if prov == "disk.csi.azure.com":
        if params.get("diskEncryptionSetID"):
            return "yes", "Azure disk, customer-managed key"
        return "no", "Azure disk, platform-managed key only"
    if prov == "cinder.csi.openstack.org":
        return "unknown", "Cinder: depends on the OpenStack volume type"
    if prov == "rancher.io/local-path":
        return "no", "local-path: a plain directory on the node"
    return "unknown", f"provisioner {prov}"


def test_volume_encryption(kube, results, opts):
    """Every PersistentVolumeClaim in the FRIDGE namespaces is on an encrypted storage class."""
    g = "storage"
    scs = {sc["metadata"]["name"]: sc for sc in kube.json("get", "storageclass")["items"]}
    default = next(
        (n for n, sc in scs.items() if sc["metadata"].get("annotations", {}).get(DEFAULT_SC_ANNOTATION) == "true"),
        None,
    )
    namespaces = sorted(set(FRIDGE_NAMESPACES) | {opts["job_ns"]})
    pvcs = []
    for ns in namespaces:
        pvcs += kube.json("get", "pvc", "-n", ns)["items"]
    if not pvcs:
        pytest.skip(f"no PersistentVolumeClaims in {', '.join(namespaces)}")

    used = set()
    for i, pvc in enumerate(sorted(pvcs, key=lambda p: (p["metadata"]["namespace"], p["metadata"]["name"])), 1):
        ns, name = pvc["metadata"]["namespace"], pvc["metadata"]["name"]
        sc_name = pvc["spec"].get("storageClassName") or default
        desc = f"{ns}/{name} on encrypted storage ({sc_name or 'no storage class'})"
        if sc_name not in scs:
            results.check(f"V{i}", g, desc, "yes", "no class")
            continue
        used.add(sc_name)
        enc, how = _sc_encryption(scs[sc_name])
        if enc == "yes":
            results.check(f"V{i}", g, desc, "yes", "yes")
        elif enc == "no" and opts["k8s_env"] == "k3s":
            results.check(f"V{i}", g, desc, "no", "no", finding=True,
                          note=f"{how}. The k3s target is for local development: synthetic data only")
        elif enc == "no":
            results.check(f"V{i}", g, desc, "yes", "no")
        else:
            results.check(f"V{i}", g, desc, "unknown", "unknown", finding=True, note=f"{how}: check by hand")
    for j, sc_name in enumerate(sorted(used), 1):
        results.info(f"V0.{j}", g, f"storage class {sc_name}", _sc_encryption(scs[sc_name])[1])
    assert_none_unexpected(results, g)


def test_node_storage(nodes, cluster, results, opts):
    """Where each node keeps the cluster's secrets, whether that's encrypted, and whether the unlock key is kept off it."""
    g = "node-storage"
    strict = opts["expect_node_encryption"]

    def record(rid, desc, good, actual, expected_good, note, must):
        """good: the actual value is acceptable. must: a bad value fails (else it's a finding)."""
        if good:
            results.check(rid, g, desc, actual, actual)
        elif must:
            results.check(rid, g, desc, expected_good, actual, note=note)
        else:
            results.check(rid, g, desc, actual, actual, finding=True, note=note)

    for i, node in enumerate(sorted(cluster.node_ips), start=1):
        server = node in cluster.server_nodes
        j = 0
        for path, kind, server_only, what in NODE_PATHS:
            if server_only and not server:
                continue
            j += 1
            rid, desc = f"E{i}.{j}", f"{node}: {path} ({what})"
            rc, out = nodes.sh(node, STORAGE_OF, path)
            state = out.split()[0] if rc == 0 and out else "error"
            if state == "absent":
                results.info(rid, g, desc, "absent")
                continue
            if state == "error":
                results.check(rid, g, desc, "encrypted", "error", note=f"could not check: {out[:200]}")
                continue
            note = CORE_NOTE if kind == "core" else SCRATCH_NOTE
            record(rid, desc, state in ("encrypted", "tmpfs"), state, "encrypted", note,
                   must=strict and kind == "core")

        rc, out = nodes.sh(node, SWAP)
        plain = [line.split()[0] for line in out.splitlines() if line.endswith(" plain")] if rc == 0 else []
        actual = "error" if rc != 0 else ("none" if not out else ("plain" if plain else "encrypted"))
        record(f"E{i}.s", f"{node}: swap off or encrypted", actual in ("none", "encrypted"), actual, "none",
               f"unencrypted swap ({', '.join(plain) or out[:100]}) can hold secrets paged out of memory",
               must=strict or actual == "error")

        rc, out = nodes.sh(node, CRYPTTAB_KEYS)
        actual = "error" if rc != 0 else ("none" if not out else "stored")
        record(f"E{i}.k", f"{node}: no disk unlock key stored on the node (/etc/crypttab)", actual == "none", actual,
               "none", f"crypttab names a key file ({'; '.join(out.splitlines())[:150]}), so the disk unlocks "
               "itself: the encryption doesn't protect against offline access", must=strict or actual == "error")

        if server:
            rc, out = nodes.sh(node, SECRETS_ENCRYPTION)
            # e.g. "Enabled" or "Disabled, no configuration file found": keep the first word
            actual = out.split(",")[0].strip() if rc == 0 and out else "unknown"
            desc = f"{node}: k3s secrets encryption in etcd"
            if actual == "unknown":
                results.info(f"E{i}.e", g, desc, "unknown (not k3s, or the k3s CLI failed)")
            else:
                record(f"E{i}.e", desc, actual == "Enabled", actual, "Enabled",
                       "Kubernetes Secrets (the Longhorn key, API and S3 credentials) are in plain text in etcd and "
                       "its snapshots", must=strict)
    assert_none_unexpected(results, g)
