"""FRIDGE post-deploy security checks: options, shared fixtures and the summary table."""

import json
import os

import pytest

from fridgecheck.kube import Kubectl
from fridgecheck.node import NodeShell
from fridgecheck.probes import ProbeSet, discover
from fridgecheck.results import FINDING, UNEXPECTED, Results

K8S_ENVS = ("k3s", "dawn", "zenith", "aks")


def pytest_addoption(parser):
    g = parser.getgroup("fridge", "FRIDGE security checks")
    g.addoption("--kubeconfig", default=os.environ.get("KUBECONFIG"), help="kubeconfig for the isolated cluster")
    g.addoption("--context", default=None, help="kubeconfig context for the isolated cluster")
    g.addoption("--k8s-env", default="k3s", choices=K8S_ENVS, help="deployment target (default k3s)")
    g.addoption("--job-namespace", default="argo-workflows", help="namespace where workflow (job) pods run")
    g.addoption("--probe-image", default="busybox:1.37",
                help="image for the probe pods; needs sh, nc and nslookup (busybox). Must be pullable by the cluster")
    g.addoption("--keep", action="store_true", help="leave the probe pods running afterwards")
    g.addoption("--default-deny", action="store_true",
                help="a clusterwide Cilium default deny is applied: expect namespaces with no policy to be denied too")
    g.addoption("--expect-lockdown", action="store_true",
                help="the hosting admins' network lockdown is done: expect no internet even without Cilium policy, "
                     "and check it from each node's own network (hostNetwork probes in a privileged namespace)")
    g.addoption("--harbor", default=None, metavar="HOST[:PORT]",
                help="the registry the isolated cluster may still reach after the lockdown (port default 443); "
                     "with --expect-lockdown, checked as reachable from each node")
    g.addoption("--node-checks", action="store_true",
                help="also check each node's storage, using a privileged pod per node with the node's root filesystem "
                     "mounted read-only (in a temporary privileged namespace)")
    g.addoption("--expect-node-encryption", action="store_true",
                help="with --node-checks: the nodes keep k3s state on encrypted disks (e.g. LUKS on /var/lib/rancher), "
                     "with secrets encryption on and no stored unlock key. Without it, gaps are findings")
    g.addoption("--api-url", default=None,
                help="FRIDGE API base URL. Default: port-forward to deploy/fridge-api-server. "
                     "Credentials from FRIDGE_API_USER and FRIDGE_API_PASSWORD; API checks are skipped without them")
    g.addoption("--results-json", default=None, help="also write every result row to this JSON file")


def pytest_configure(config):
    config.fridge_results = Results()


@pytest.fixture(scope="session")
def opts(pytestconfig):
    o = pytestconfig.option
    return {
        "k8s_env": o.k8s_env,
        "job_ns": o.job_namespace,
        "open_ns": "fridge-security-check-open",
        "host_ns": "fridge-security-check-host",
        "node_ns": "fridge-security-check-node",
        "probe_image": o.probe_image,
        "keep": o.keep,
        "default_deny": o.default_deny,
        "expect_lockdown": o.expect_lockdown,
        "harbor": o.harbor,
        "node_checks": o.node_checks,
        "expect_node_encryption": o.expect_node_encryption,
        "api_url": o.api_url,
    }


@pytest.fixture(scope="session")
def results(pytestconfig) -> Results:
    return pytestconfig.fridge_results


@pytest.fixture(scope="session")
def kube(pytestconfig) -> Kubectl:
    k = Kubectl(pytestconfig.option.kubeconfig, pytestconfig.option.context)
    proc = k.run("version", "-o", "json", check=False, timeout=30)
    if proc.returncode != 0:
        pytest.exit(f"cannot reach the cluster with kubectl: {proc.stderr.strip()}", returncode=2)
    return k


@pytest.fixture(scope="session")
def cluster(kube):
    return discover(kube)


@pytest.fixture(scope="session")
def probes(kube, opts, cluster):
    p = ProbeSet(
        kube, opts["probe_image"], opts["job_ns"], opts["open_ns"], opts["keep"],
        host_ns=opts["host_ns"],
        host_nodes=list(cluster.node_ips) if opts["expect_lockdown"] else None,
    )
    try:
        p.start()
    except Exception as e:
        p.stop()
        pytest.fail(f"could not start the probe pods: {e}")
    yield p
    p.stop()


@pytest.fixture(scope="session")
def nodes(kube, opts, cluster):
    if not opts["node_checks"]:
        pytest.skip("node storage checks only with --node-checks")
    if opts["k8s_env"] == "aks":
        pytest.skip("node storage checks don't apply to AKS (node disks are managed and encrypted by Azure)")
    n = NodeShell(kube, opts["probe_image"], opts["node_ns"], list(cluster.node_ips), opts["keep"])
    try:
        n.start()
    except Exception as e:
        n.stop()
        pytest.fail(f"could not start the node pods: {e}")
    yield n
    n.stop()


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    res: Results = config.fridge_results
    if not res.rows:
        return
    tr = terminalreporter
    tr.section("FRIDGE security checks")
    tr.write_line(res.table())
    notable = res.table(only={FINDING, UNEXPECTED})
    tr.write_line("")
    if notable:
        tr.write_line("Findings and unexpected results:")
        tr.write_line(notable)
        notes = [r for r in res.rows if r.note and r.verdict in (FINDING, UNEXPECTED)]
        if notes:
            tr.write_line("")
            tr.write_line("Notes:")
            for r in notes:
                tr.write_line(f"  {r.id}: {r.note}")
    c = res.counts()
    tr.write_line(
        f"{c['ok']} ok, {c['FINDING']} findings, {c['UNEXPECTED']} unexpected, {c['INFO']} info"
    )
    path = config.option.results_json
    if path:
        with open(path, "w") as f:
            json.dump(res.as_dicts(), f, indent=2)
        tr.write_line(f"results written to {path}")
