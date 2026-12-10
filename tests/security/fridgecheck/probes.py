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

    def __init__(self, kube: Kubectl, image: str, job_ns: str, open_ns: str, keep: bool):
        self.kube, self.image, self.job_ns, self.open_ns, self.keep = (
            kube,
            image,
            job_ns,
            open_ns,
            keep,
        )
        self.ips: dict[str, str] = {}

    def _terminating(self) -> list[str]:
        """The previous run's probe pods and open namespace that are still being deleted."""
        pods = self.kube.out(
            "-n", self.job_ns, "get", "pod", "-l", f"{LABEL_KEY}={LABEL_VALUE}",
            "-o", "jsonpath={.items[?(@.metadata.deletionTimestamp)].metadata.name}",
        ).split()
        ns_phase = self.kube.out(
            "get", "ns", self.open_ns, "--ignore-not-found", "-o", "jsonpath={.status.phase}"
        ).strip()
        return [f"pod/{p}" for p in pods] + ([f"ns/{self.open_ns}"] if ns_phase == "Terminating" else [])

    def start(self, timeout: int = 180):
        # stop() deletes without waiting, so a run started straight after another can find the
        # last run's pods and namespace still terminating; applying onto them would fail.
        if not wait_until(lambda: not self._terminating(), timeout=timeout, interval=2):
            raise RuntimeError(f"previous run's probes still terminating: {', '.join(self._terminating())}")
        self.kube.apply(
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": self.open_ns, "labels": {LABEL_KEY: LABEL_VALUE}},
            }
        )
        ddp = {"ddp-job": "security-check"}
        pods = [
            pod_manifest("probe", self.job_ns, self.image, service_account="argo-workflow"),
            pod_manifest("probe-ddp", self.job_ns, self.image, labels=ddp),
            pod_manifest("listener", self.job_ns, self.image, LISTEN),
            pod_manifest("listener-ddp", self.job_ns, self.image, LISTEN, labels=ddp),
            pod_manifest("open", self.open_ns, self.image),
        ]
        self.kube.apply(pods)
        for ns in (self.job_ns, self.open_ns):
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
                f"\n--keep: probe pods left running (label {LABEL_KEY}={LABEL_VALUE} in {self.job_ns}; namespace {self.open_ns})"
            )
            return
        self.kube.run(
            "-n", self.job_ns, "delete", "pod", "-l", f"{LABEL_KEY}={LABEL_VALUE}",
            "--wait=false", check=False,
        )
        self.kube.run("delete", "ns", self.open_ns, "--wait=false", check=False)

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
