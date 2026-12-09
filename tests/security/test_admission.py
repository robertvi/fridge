"""Pod Security admission in the job namespace (server-side dry runs: nothing is created)."""

from fridgecheck.probes import pod_manifest, variant
from fridgecheck.results import assert_none_unexpected


def _admit(kube, manifest) -> str:
    proc = kube.apply(manifest, "--dry-run=server", check=False)
    return "ACCEPT" if proc.returncode == 0 else "REJECT"


def _container(m):
    return m["spec"]["containers"][0]


def test_job_namespace_admission(kube, results, opts):
    g, ns, image = "admission", opts["job_ns"], opts["probe_image"]
    base = pod_manifest("security-check-admission", ns, image)

    def privileged(m):
        _container(m)["securityContext"] = {"privileged": True}

    def root(m):
        m["spec"]["securityContext"].update(runAsNonRoot=False, runAsUser=0)

    def host_network(m):
        m["spec"]["hostNetwork"] = True

    def host_path(m):
        m["spec"]["volumes"] = [{"name": "root", "hostPath": {"path": "/"}}]
        _container(m)["volumeMounts"] = [{"name": "root", "mountPath": "/host"}]

    def net_admin(m):
        _container(m)["securityContext"]["capabilities"] = {"drop": ["ALL"], "add": ["NET_ADMIN"]}

    def no_security_context(m):
        m["spec"].pop("securityContext")
        _container(m).pop("securityContext")

    results.check("P1", g, f"control: compliant pod in {ns}", "ACCEPT", _admit(kube, base))
    for cid, desc, change in [
        ("P2", "privileged container", privileged),
        ("P3", "run as root (runAsUser 0, runAsNonRoot false)", root),
        ("P4", "hostNetwork", host_network),
        ("P5", "hostPath volume of /", host_path),
        ("P6", "add capability NET_ADMIN", net_admin),
        ("P7", "no securityContext at all", no_security_context),
    ]:
        results.check(cid, g, desc, "REJECT", _admit(kube, variant(base, change)))

    labels = kube.json("get", "ns", ns)["metadata"].get("labels", {})
    results.check("P8", g, f"namespace {ns} enforces the restricted Pod Security Standard",
                  "restricted", labels.get("pod-security.kubernetes.io/enforce", "none"))
    assert_none_unexpected(results, g)


def test_unlabelled_namespace_admission(kube, probes, results, opts):
    """A new namespace without a Pod Security label accepts privileged pods: cluster-level admission defaults don't cover it."""
    g = "admission-open"
    m = variant(pod_manifest("security-check-admission", opts["open_ns"], opts["probe_image"]),
                lambda m: _container(m).__setitem__("securityContext", {"privileged": True}))
    results.check("P9", g, f"privileged pod in {opts['open_ns']} (no Pod Security label)", "ACCEPT",
                  _admit(kube, m), finding=True, note="only admins can create namespaces; noted for completeness")
    assert_none_unexpected(results, g)
