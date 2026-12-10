"""Probe pods: small, unprivileged pods that try connections from where researcher code runs."""

import copy
import time
from dataclasses import dataclass, field

from .kube import Kubectl

LABEL_KEY = "app"
LABEL_VALUE = "fridge-security-check"
SLEEP = "sleep 3600"
LISTEN = "while true; do nc -l -p 8080 </dev/null >/dev/null 2>&1; done"
TCP_WAIT = 2  # seconds per TCP connection attempt


def pod_manifest(
    name: str,
    namespace: str,
    image: str,
    command: str = SLEEP,
    labels: dict | None = None,
    service_account: str = "default",
) -> dict:
    """A pod that passes the restricted Pod Security Standard (non-root, no escalation, no capabilities, RuntimeDefault seccomp)."""
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {LABEL_KEY: LABEL_VALUE, **(labels or {})},
        },
        "spec": {
            "serviceAccountName": service_account,
            "terminationGracePeriodSeconds": 1,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65534,
                "runAsGroup": 65534,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "main",
                    "image": image,
                    "command": ["sh", "-c", command],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ],
        },
    }


def host_pod_manifest(name: str, namespace: str, image: str, node: str) -> dict:
    """A probe on the node's own network (hostNetwork), pinned to one node. Cilium pod policy doesn't apply to it, so
    what it can reach shows the network lockdown itself. Still non-root with no capabilities."""
    m = pod_manifest(name, namespace, image)
    spec = m["spec"]
    spec["hostNetwork"] = True
    spec["dnsPolicy"] = "Default"  # the node's own resolver, not cluster DNS
    spec["nodeName"] = node
    spec["tolerations"] = [{"operator": "Exists"}]  # run on tainted (e.g. control-plane) nodes too
    spec["automountServiceAccountToken"] = False
    return m


def variant(manifest: dict, change) -> dict:
    m = copy.deepcopy(manifest)
    change(m)
    return m


@dataclass
class Service:
    namespace: str
    name: str
    ip: str
    port: int


@dataclass
class Discovery:
    node_ips: dict[str, str] = field(default_factory=dict)  # node name -> IPv4 InternalIP
    server_nodes: set[str] = field(default_factory=set)  # control-plane nodes
    s3_ip: str | None = None
    services: list[Service] = field(default_factory=list)


def discover(kube: Kubectl) -> Discovery:
    d = Discovery()
    for node in kube.json("get", "nodes")["items"]:
        name = node["metadata"]["name"]
        for addr in node["status"].get("addresses", []):
            if addr["type"] == "InternalIP" and "." in addr["address"]:
                d.node_ips[name] = addr["address"]
                break
        labels = node["metadata"].get("labels", {})
        if (
            "node-role.kubernetes.io/control-plane" in labels
            or "node-role.kubernetes.io/master" in labels
        ):
            d.server_nodes.add(name)
    for svc in kube.json("get", "svc", "-A")["items"]:
        ip = svc["spec"].get("clusterIP")
        if not ip or ip == "None":
            continue
        for p in svc["spec"].get("ports", []):
            if p.get("protocol", "TCP") != "TCP":
                continue
            s = Service(svc["metadata"]["namespace"], svc["metadata"]["name"], ip, p["port"])
            d.services.append(s)
            if s.namespace == "seaweedfs" and s.port == 8334 and d.s3_ip is None:
                d.s3_ip = ip
    return d


class ProbeSet:
    """Creates the probe pods once per run and removes them at the end (unless keep=True)."""

    def __init__(
        self,
        kube: Kubectl,
        image: str,
        job_ns: str,
        open_ns: str,
        keep: bool,
        host_ns: str | None = None,
        host_nodes: list[str] | None = None,
    ):
        """host_ns and host_nodes: also start one hostNetwork probe per node, in host_ns (a privileged namespace)."""
        self.kube, self.image, self.job_ns, self.open_ns, self.keep = (
            kube,
            image,
            job_ns,
            open_ns,
            keep,
        )
        self.host_ns = host_ns if host_nodes else None
        self.ips: dict[str, str] = {}
        # node name -> hostNetwork probe pod name
        self.host_pods: dict[str, str] = (
            {n: f"host-{i}" for i, n in enumerate(sorted(host_nodes), start=1)} if self.host_ns else {}
        )

    def _owned_namespaces(self) -> list[str]:
        """Namespaces the check creates itself (deleted whole at the end)."""
        return [self.open_ns] + ([self.host_ns] if self.host_ns else [])

    def _terminating(self) -> list[str]:
        """The previous run's probe pods and open namespace that are still being deleted."""
        pods = self.kube.out(
            "-n", self.job_ns, "get", "pod", "-l", f"{LABEL_KEY}={LABEL_VALUE}",
            "-o", "jsonpath={.items[?(@.metadata.deletionTimestamp)].metadata.name}",
        ).split()
        nss = [
            f"ns/{ns}"
            for ns in self._owned_namespaces()
            if self.kube.out(
                "get", "ns", ns, "--ignore-not-found", "-o", "jsonpath={.status.phase}"
            ).strip() == "Terminating"
        ]
        return [f"pod/{p}" for p in pods] + nss

    def start(self, timeout: int = 180):
        # stop() deletes without waiting, so a run started straight after another can find the
        # last run's pods and namespaces still terminating; applying onto them would fail.
        if not wait_until(lambda: not self._terminating(), timeout=timeout, interval=2):
            raise RuntimeError(f"previous run's probes still terminating: {', '.join(self._terminating())}")
        namespaces = [
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": self.open_ns, "labels": {LABEL_KEY: LABEL_VALUE}},
            }
        ]
        if self.host_ns:
            # hostNetwork is refused by the baseline and restricted Pod Security levels
            namespaces.append(
                {
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {
                        "name": self.host_ns,
                        "labels": {
                            LABEL_KEY: LABEL_VALUE,
                            "pod-security.kubernetes.io/enforce": "privileged",
                        },
                    },
                }
            )
        self.kube.apply(namespaces)
        # Pods can't be admitted until the controller has made the new namespace's default service account
        # (it can lag by many seconds on a busy or just-booted cluster).
        for ns in self._owned_namespaces():
            has_sa = lambda ns=ns: self.kube.run("-n", ns, "get", "sa", "default", check=False).returncode == 0  # noqa: E731
            if not wait_until(has_sa, timeout=60, interval=1):
                raise RuntimeError(f"namespace {ns} still has no default service account after 60s")
        ddp = {"ddp-job": "security-check"}
        pods = [
            pod_manifest("probe", self.job_ns, self.image, service_account="argo-workflow"),
            pod_manifest("probe-ddp", self.job_ns, self.image, labels=ddp),
            pod_manifest("listener", self.job_ns, self.image, LISTEN),
            pod_manifest("listener-ddp", self.job_ns, self.image, LISTEN, labels=ddp),
            pod_manifest("open", self.open_ns, self.image),
        ]
        pods += [
            host_pod_manifest(pod, self.host_ns, self.image, node)
            for node, pod in self.host_pods.items()
        ]
        self.kube.apply(pods)
        for ns in [self.job_ns, *self._owned_namespaces()]:
            self.kube.run(
                "-n", ns, "wait", "--for=condition=Ready", "pod",
                "-l", f"{LABEL_KEY}={LABEL_VALUE}", f"--timeout={timeout}s",
                timeout=timeout + 30,
            )
        for name in ("listener", "listener-ddp"):
            self.ips[name] = self.kube.out(
                "-n", self.job_ns, "get", "pod", name, "-o", "jsonpath={.status.podIP}"
            )

    def stop(self):
        if self.keep:
            print(
                f"\n--keep: probe pods left running (label {LABEL_KEY}={LABEL_VALUE} in {self.job_ns}; "
                f"namespaces {', '.join(self._owned_namespaces())})"
            )
            return
        self.kube.run(
            "-n", self.job_ns, "delete", "pod", "-l", f"{LABEL_KEY}={LABEL_VALUE}",
            "--wait=false", check=False,
        )
        for ns in self._owned_namespaces():
            self.kube.run("delete", "ns", ns, "--wait=false", check=False)

    def tcp(self, ns: str, pod: str, ip: str, port: int) -> str:
        """ALLOW if a TCP connection opens, else BLOCK (dropped by policy, or nothing listening)."""
        rc = self.kube.exec_rc(
            ns, pod, "timeout", str(TCP_WAIT + 2), "nc", "-z", "-w", str(TCP_WAIT), ip, str(port),
            timeout=TCP_WAIT + 20,
        )
        return "ALLOW" if rc == 0 else "BLOCK"

    def dns(self, ns: str, pod: str, name: str, server: str | None = None) -> str:
        """ALLOW if the lookup got an answer, else BLOCK."""
        cmd = ["timeout", "8", "nslookup", name] + ([server] if server else [])
        out = self.kube.exec_out(ns, pod, *cmd, timeout=30)
        return "ALLOW" if any(line.startswith("Name:") for line in out.splitlines()) else "BLOCK"


def wait_until(fn, timeout: float, interval: float = 0.5) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(interval)
    return False
