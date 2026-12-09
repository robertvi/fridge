"""What the job pods' service accounts may do (kubectl auth can-i, impersonating them)."""

from fridgecheck.results import assert_none_unexpected


def test_job_service_accounts(kube, results, opts):
    g, ns = "rbac", opts["job_ns"]
    sa = f"system:serviceaccount:{ns}:argo-workflow"
    default_sa = f"system:serviceaccount:{ns}:default"

    def yn(verb, resource, namespace=ns, who=sa):
        return "yes" if kube.can_i(verb, resource, namespace, who) else "no"

    for cid, desc, verb, res, nsx, who, exp in [
        ("R1", "argo-workflow: get secrets", "get", "secrets", ns, sa, "no"),
        ("R2", "argo-workflow: list pods", "list", "pods", ns, sa, "no"),
        ("R3", "argo-workflow: create pods", "create", "pods", ns, sa, "no"),
        ("R4", "argo-workflow: create workflows", "create", "workflows.argoproj.io", ns, sa, "no"),
        ("R5", "argo-workflow: get secrets in seaweedfs", "get", "secrets", "seaweedfs", sa, "no"),
        ("R6", "control: argo-workflow: create workflowtaskresults", "create",
         "workflowtaskresults.argoproj.io", ns, sa, "yes"),
        ("R7", "default SA: get secrets", "get", "secrets", ns, default_sa, "no"),
        ("R8", "default SA: create pods", "create", "pods", ns, default_sa, "no"),
    ]:
        results.check(cid, g, desc, exp, yn(verb, res, nsx, who))
    assert_none_unexpected(results, g)
