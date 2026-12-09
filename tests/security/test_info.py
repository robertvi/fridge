"""Informational: versions and settings that matter when reading the other results. These never fail."""

import json


def test_versions_and_settings(kube, cluster, results, opts):
    g = "info"
    v = json.loads(kube.out("version", "-o", "json"))
    results.info("I1", g, "Kubernetes server version", v.get("serverVersion", {}).get("gitVersion", "?"))
    results.info("I2", g, "deployment target (--k8s-env)", opts["k8s_env"])
    results.info("I3", g, "nodes (server / total)", f"{len(cluster.server_nodes)}/{len(cluster.node_ips)}")

    cfg = kube.run("-n", "kube-system", "get", "configmap", "cilium-config", "-o", "json", check=False)
    data = json.loads(cfg.stdout).get("data", {}) if cfg.returncode == 0 else {}
    ds = kube.run("-n", "kube-system", "get", "ds", "cilium", "-o", "json", check=False)
    image = "?"
    if ds.returncode == 0:
        image = json.loads(ds.stdout)["spec"]["template"]["spec"]["containers"][0]["image"].split("@")[0]
    results.info("I4", g, "Cilium agent image", image.rsplit("/", 1)[-1])
    results.info("I5", g, "Cilium host firewall (enable-host-firewall)", data.get("enable-host-firewall", "false"))
    results.info("I6", g, "Cilium policy audit mode", data.get("policy-audit-mode", "false"))
    results.info("I7", g, "Cilium kube-proxy replacement", data.get("kube-proxy-replacement", "?"))

    ccnps = kube.run("get", "ciliumclusterwidenetworkpolicies", "-o", "json", check=False)
    names = [i["metadata"]["name"] for i in json.loads(ccnps.stdout).get("items", [])] if ccnps.returncode == 0 else []
    results.info("I8", g, "clusterwide Cilium policies", ", ".join(names) or "none")
