"""Which pods have Cilium policy enforcement, read from the Cilium agent (read-only).

A pod with enforcement "none" is selected by no policy: it can reach, and be reached by, anything the infrastructure allows.
The FRIDGE data path (job, storage and API namespaces) must be enforced both ways. Other namespaces without policy are
reported as findings: a clusterwide default deny (or a policy per namespace) would close them.
"""

import json

import pytest

from fridgecheck.results import assert_none_unexpected

MUST_ENFORCE = ("argo-workflows", "seaweedfs", "fridge-api", "argo-server")

# Known, accepted gaps in the FRIDGE namespaces: (namespace, pod name prefix) -> (enforcement seen, explanation).
# Reported as FINDING while they match; if the policy is fixed (enforcement "both") the row turns ok by itself.
KNOWN_GAPS = {
    ("argo-server", "argo-workflows-workflow-controller-"): (
        "egress",
        "the argo-workflows-controller CNP (argo_server.yaml) has no ingress section, so inbound traffic is not "
        "restricted. Job pods can't use it (their own egress policy blocks them); pods in namespaces without "
        "policy can. Health probes come from the node and are always allowed. Nothing in FRIDGE scrapes the "
        "controller's metrics today; suggest an empty ingress rule, or allow only Prometheus to the metrics port "
        "(9090) if it's scraped",
    ),
}


def _known_gap(ns: str, pod: str):
    for (gns, prefix), gap in KNOWN_GAPS.items():
        if ns == gns and pod.startswith(prefix):
            return gap
    return None


def _endpoints(kube):
    pods = kube.json("get", "pods", "-n", "kube-system", "-l", "k8s-app=cilium")["items"]
    seen, eps = set(), []
    for pod in pods:  # one agent per node; each lists its own node's endpoints
        out = kube.out("-n", "kube-system", "exec", pod["metadata"]["name"], "-c", "cilium-agent", "--",
                       "cilium-dbg", "endpoint", "list", "-o", "json", check=False)
        for ep in json.loads(out or "[]"):
            ext = ep.get("status", {}).get("external-identifiers", {})
            if not ext.get("k8s-pod-name"):
                continue  # reserved identities (host, health): see test_info
            key = (ext.get("k8s-namespace"), ext["k8s-pod-name"])
            if key in seen:
                continue
            seen.add(key)
            enf = ep.get("status", {}).get("policy", {}).get("realized", {}).get("policy-enabled", "?")
            eps.append((key[0], key[1], enf))
    return eps


def _running_pods(kube, namespaces) -> set[tuple[str, str]]:
    """Running pods on the pod network (hostNetwork pods have no Cilium endpoint of their own)."""
    out = set()
    for ns in namespaces:
        for pod in kube.json("get", "pods", "-n", ns, "--field-selector=status.phase=Running")["items"]:
            if not pod["spec"].get("hostNetwork"):
                out.add((ns, pod["metadata"]["name"]))
    return out


def test_policy_enforcement(kube, results, opts):
    g = "coverage"
    eps = _endpoints(kube)
    if not eps:
        pytest.skip("could not read endpoints from the Cilium agent (cilium-dbg endpoint list)")
    must = set(MUST_ENFORCE) | {opts["job_ns"]}
    unenforced_ns = {}
    n = 0
    for ns, pod, enf in sorted(eps):
        if ns in (opts["open_ns"], opts["host_ns"]):
            continue  # our own probe namespaces, deliberately without policy
        if ns in must:
            n += 1
            gap = _known_gap(ns, pod)
            if gap and enf == gap[0]:
                results.check(f"C{n}", g, f"{ns}/{pod} policy enforcement (known gap)", gap[0], enf,
                              finding=True, note=gap[1])
            else:
                results.check(f"C{n}", g, f"{ns}/{pod} policy enforcement", "both", enf)
        elif enf != "both":
            unenforced_ns.setdefault(ns, []).append(f"{pod}={enf}")
    # A running pod the agents don't list isn't under policy at all (or Cilium hasn't caught up, e.g. just after a boot)
    listed = {(ns, pod) for ns, pod, _ in eps}
    for ns, pod in sorted(_running_pods(kube, must) - listed):
        n += 1
        results.check(f"C{n}", g, f"{ns}/{pod} has a Cilium endpoint", "yes", "no")
    for ns, pods in sorted(unenforced_ns.items()):
        n += 1
        results.check(f"C{n}", g, f"namespace {ns}: {len(pods)} pod(s) not fully enforced",
                      "gap", "gap", finding=True, note=", ".join(pods))
    assert_none_unexpected(results, g)
