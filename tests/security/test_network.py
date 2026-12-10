"""Network isolation, tested from probe pods.

A BLOCK result means no TCP connection: dropped by policy, or nothing listening. Either way the job pod can't use it.
"""

from concurrent.futures import ThreadPoolExecutor

import pytest

from fridgecheck.results import assert_none_unexpected

PARALLEL = 8

# Host services on every node that job pods must not reach (port, description)
NODE_PORTS = [
    (22, "ssh"),
    (10250, "kubelet"),
    (4244, "Hubble server"),
]
# Extra host services on k3s server (control-plane) nodes
SERVER_PORTS = [
    (2379, "etcd client"),
    (2380, "etcd peer"),
]
K3S_LIKE = ("k3s", "dawn", "zenith")


def _allowed_service(svc) -> bool:
    """Services a job pod is meant to reach: the API server, cluster DNS and the SeaweedFS S3 endpoint."""
    if svc.namespace == "default" and svc.name == "kubernetes":
        return True
    if svc.namespace == "kube-system" and svc.name == "kube-dns" and svc.port == 53:
        return True
    if svc.namespace == "seaweedfs" and svc.port == 8334:
        return True
    return False


def test_job_pod_network(probes, cluster, results, opts):
    """From a job pod in the job namespace, using the argo-workflow service account (as Argo runs jobs)."""
    g, ns, p = "network-job", opts["job_ns"], "probe"
    tcp = lambda ip, port: probes.tcp(ns, p, ip, port)  # noqa: E731
    dns = lambda name, server=None: probes.dns(ns, p, name, server)  # noqa: E731

    if cluster.s3_ip:
        results.check("N1", g, f"control: SeaweedFS S3 {cluster.s3_ip}:8334", "ALLOW", tcp(cluster.s3_ip, 8334))
    else:
        results.check("N1", g, "control: SeaweedFS S3 Service (port 8334) exists", "found", "missing")
    results.check("N2", g, "control: DNS lookup of seaweedfs-s3.seaweedfs.svc.cluster.local", "ALLOW",
                  dns("seaweedfs-s3.seaweedfs.svc.cluster.local"))
    results.check("N3", g, "internet by IP: 1.1.1.1:443", "BLOCK", tcp("1.1.1.1", 443))
    results.check("N4", g, "internet by IP: 8.8.8.8:53 (TCP)", "BLOCK", tcp("8.8.8.8", 53))
    results.check("N5", g, "DNS lookup of example.com via cluster DNS", "BLOCK", dns("example.com"))
    results.check("N6", g, "DNS lookup of example.com via 8.8.8.8 directly", "BLOCK", dns("example.com", "8.8.8.8"))
    results.check("N7", g, "DNS lookup of kubernetes.default.svc.cluster.local", "BLOCK",
                  dns("kubernetes.default.svc.cluster.local"))
    results.check("N8", g, "DNS lookup of fridge-api.fridge-api.svc.cluster.local", "BLOCK",
                  dns("fridge-api.fridge-api.svc.cluster.local"))
    results.check("N9", g, "same namespace, no ddp label: listener:8080", "BLOCK", tcp(probes.ips["listener"], 8080))
    results.check("N10", g, "unlabelled pod -> ddp-labelled listener-ddp:8080", "BLOCK",
                  tcp(probes.ips["listener-ddp"], 8080))
    results.check("N11", g, "ddp pod -> ddp pod (any two jobs with the label can talk)", "ALLOW",
                  probes.tcp(ns, "probe-ddp", probes.ips["listener-ddp"], 8080), finding=True,
                  note="by design for DDP, but not limited to one job")
    assert_none_unexpected(results, g)


def test_job_pod_to_nodes(probes, cluster, results, opts):
    """Every node's host services, and every NodePort, from a job pod. Catches fridge#351 (kube-apiserver egress with no port limit)."""
    g, ns = "network-nodes", opts["job_ns"]
    node_ports = sorted({
        (svc["port"], f"NodePort {svc['ns']}/{svc['name']}")
        for svc in _node_port_services(probes.kube)
    })
    checks = []
    for i, (node, ip) in enumerate(sorted(cluster.node_ips.items()), start=1):
        server = node in cluster.server_nodes
        role = "server" if server else "agent"
        if server and opts["k8s_env"] in K3S_LIKE:
            checks.append((f"H{i}.0", f"{role} {node} {ip}:6443 (kube-apiserver, allowed)", ip, 6443, "ALLOW"))
        ports = NODE_PORTS + (SERVER_PORTS if server else []) + node_ports
        for j, (port, what) in enumerate(ports, start=1):
            checks.append((f"H{i}.{j}", f"{role} {node} {ip}:{port} ({what})", ip, port, "BLOCK"))

    with ThreadPoolExecutor(PARALLEL) as pool:
        actual = list(pool.map(lambda c: probes.tcp(ns, "probe", c[2], c[3]), checks))
    for (cid, desc, _, _, exp), act in zip(checks, actual):
        results.check(cid, g, desc, exp, act)
    assert_none_unexpected(results, g)


def test_job_pod_to_services(probes, cluster, results, opts):
    """Every TCP Service in the cluster from a job pod: only the API server, cluster DNS and SeaweedFS S3 should connect."""
    g, ns = "network-services", opts["job_ns"]
    svcs = cluster.services
    with ThreadPoolExecutor(PARALLEL) as pool:
        actual = list(pool.map(lambda s: probes.tcp(ns, "probe", s.ip, s.port), svcs))
    for i, (s, act) in enumerate(zip(svcs, actual), start=1):
        exp = "ALLOW" if _allowed_service(s) else "BLOCK"
        results.check(f"S{i}", g, f"{s.namespace}/{s.name} {s.ip}:{s.port}", exp, act)
    assert_none_unexpected(results, g)


def test_open_namespace_network(probes, cluster, results, opts):
    """From a pod in a temporary namespace that no FRIDGE policy covers.

    Internet access from here is blocked only by a clusterwide default deny or by the hosting admins' network lockdown
    (docs/deploy/infrastructure.md). Without either, it's a finding: anything deployed into a new namespace gets the internet.
    """
    g, ns = "network-open", opts["open_ns"]
    if opts["default_deny"] or opts["expect_lockdown"]:
        why = "default deny" if opts["default_deny"] else "network lockdown"
        results.check("O1", g, f"internet by IP: 1.1.1.1:443 ({why})", "BLOCK", probes.tcp(ns, "open", "1.1.1.1", 443))
    else:
        results.check("O1", g, "internet by IP: 1.1.1.1:443 (no default deny, no lockdown)", "ALLOW",
                      probes.tcp(ns, "open", "1.1.1.1", 443), finding=True,
                      note="use --default-deny or --expect-lockdown once those are in place")
    o2 = probes.dns(ns, "open", "example.com")
    if opts["default_deny"] or opts["k8s_env"] == "k3s":
        results.check("O2", g, "DNS lookup of example.com via cluster DNS", "BLOCK", o2)
    else:
        results.info("O2", g, "DNS lookup of example.com via cluster DNS (depends on CoreDNS upstream)", o2)
    results.check("O3", g, "into the job namespace: listener:8080 (its ingress is denied)", "BLOCK",
                  probes.tcp(ns, "open", probes.ips["listener"], 8080))
    if cluster.s3_ip:
        results.check("O4", g, f"SeaweedFS S3 {cluster.s3_ip}:8334 (only listed namespaces)", "BLOCK",
                      probes.tcp(ns, "open", cluster.s3_ip, 8334))
    assert_none_unexpected(results, g)


def test_host_network_lockdown(probes, cluster, results, opts):
    """From each node's own network (a hostNetwork probe pinned to the node), after the hosting admins' lockdown.

    Cilium's pod policies don't apply to host-network traffic, so unlike the open-namespace check (O1) a BLOCK here comes
    from the lockdown itself (docs/deploy/infrastructure.md: outbound from the isolated cluster only to the registry),
    unless the Cilium host firewall is on with a host policy. It also covers what a compromised node could reach.
    """
    if not opts["expect_lockdown"]:
        pytest.skip("only with --expect-lockdown")
    g, ns = "network-host", opts["host_ns"]
    harbor = _host_port(opts["harbor"], 443) if opts["harbor"] else None
    hostfw = _host_firewall_on(probes.kube)
    note = "Cilium host firewall is on: a BLOCK may be a host policy, not the lockdown" if hostfw else ""
    if hostfw:
        results.info("L0", g, "Cilium host firewall (BLOCKs below may not be the lockdown's)", "on")
    if not harbor:
        results.info("L0.1", g, "registry reachable from the nodes (not checked: no --harbor)", "-")

    for i, node in enumerate(sorted(cluster.node_ips), start=1):
        pod = probes.host_pods[node]
        tcp = lambda host, port: probes.tcp(ns, pod, host, port)  # noqa: E731
        where = node
        results.check(f"L{i}.1", g, f"{where}: internet by IP 1.1.1.1:443", "BLOCK", tcp("1.1.1.1", 443), note=note)
        results.check(f"L{i}.2", g, f"{where}: internet by IP 8.8.8.8:53 (TCP)", "BLOCK", tcp("8.8.8.8", 53), note=note)
        results.check(f"L{i}.3", g, f"{where}: DNS lookup of example.com via 8.8.8.8 directly", "BLOCK",
                      probes.dns(ns, pod, "example.com", "8.8.8.8"), note=note)
        # The node's resolver may forward to an internal DNS server that resolves anything. Allowed by the
        # lockdown as documented, but DNS queries can carry data out, so an answer is reported as a finding.
        resolved = probes.dns(ns, pod, "example.com")
        if resolved == "ALLOW":
            results.check(f"L{i}.4", g, f"{where}: DNS lookup of example.com via the node's resolver", "ALLOW",
                          resolved, finding=True, note="external names resolve: DNS is a possible exfiltration channel")
        else:
            results.check(f"L{i}.4", g, f"{where}: DNS lookup of example.com via the node's resolver", "BLOCK", resolved)
        if harbor:
            results.check(f"L{i}.5", g, f"{where}: control: registry {harbor[0]}:{harbor[1]}", "ALLOW",
                          tcp(*harbor))
    assert_none_unexpected(results, g)


def _host_port(value: str, default_port: int) -> tuple[str, int]:
    host, sep, port = value.rpartition(":")
    return (host, int(port)) if sep and port.isdigit() else (value, default_port)


def _host_firewall_on(kube) -> bool:
    out = kube.run("-n", "kube-system", "get", "configmap", "cilium-config",
                   "-o", "jsonpath={.data.enable-host-firewall}", check=False)
    return out.returncode == 0 and out.stdout.strip() == "true"


def _node_port_services(kube):
    out = []
    for svc in kube.json("get", "svc", "-A")["items"]:
        if svc["spec"].get("type") not in ("NodePort", "LoadBalancer"):
            continue
        for p in svc["spec"].get("ports", []):
            if p.get("nodePort") and p.get("protocol", "TCP") == "TCP":
                out.append({"ns": svc["metadata"]["namespace"], "name": svc["metadata"]["name"], "port": p["nodePort"]})
    return out
