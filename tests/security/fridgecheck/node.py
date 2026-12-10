"""Read-only access to each node's own filesystem, for the node storage checks (--node-checks only).

One privileged pod per node, in a temporary namespace that allows privileged pods. The node's root filesystem is
mounted read-only at /host, and commands run on the node's own tools with `chroot /host`. The checks only read
mount and device information and a few settings. They never print file contents.
"""

from .kube import Kubectl
from .probes import LABEL_KEY, LABEL_VALUE, SLEEP, wait_until


def node_pod_manifest(name: str, namespace: str, image: str, node: str) -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace, "labels": {LABEL_KEY: LABEL_VALUE}},
        "spec": {
            "nodeName": node,
            "tolerations": [{"operator": "Exists"}],
            "hostNetwork": True,  # `k3s secrets-encrypt status` talks to the API server on the node's localhost
            "hostPID": False,
            "automountServiceAccountToken": False,
            "terminationGracePeriodSeconds": 1,
            "containers": [
                {
                    "name": "main",
                    "image": image,
                    "command": ["sh", "-c", SLEEP],
                    "securityContext": {"privileged": True, "runAsUser": 0},
                    "volumeMounts": [
                        {"name": "host", "mountPath": "/host", "readOnly": True, "recursiveReadOnly": "IfPossible"}
                    ],
                }
            ],
            "volumes": [{"name": "host", "hostPath": {"path": "/", "type": "Directory"}}],
        },
    }


class NodeShell:
    """Creates one node pod per node once per run, and removes them (and their namespace) at the end unless keep=True."""

    def __init__(self, kube: Kubectl, image: str, namespace: str, nodes: list[str], keep: bool):
        self.kube, self.image, self.ns, self.keep = kube, image, namespace, keep
        self.pods = {n: f"node-{i}" for i, n in enumerate(sorted(nodes), start=1)}

    def _phase(self) -> str:
        return self.kube.out(
            "get", "ns", self.ns, "--ignore-not-found", "-o", "jsonpath={.status.phase}"
        ).strip()

    def start(self, timeout: int = 180):
        if not wait_until(lambda: self._phase() != "Terminating", timeout=timeout, interval=2):
            raise RuntimeError(f"namespace {self.ns} from a previous run is still terminating")
        self.kube.apply(
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": self.ns,
                    "labels": {LABEL_KEY: LABEL_VALUE, "pod-security.kubernetes.io/enforce": "privileged"},
                },
            }
        )
        has_sa = lambda: self.kube.run("-n", self.ns, "get", "sa", "default", check=False).returncode == 0  # noqa: E731
        if not wait_until(has_sa, timeout=60, interval=1):
            raise RuntimeError(f"namespace {self.ns} still has no default service account after 60s")
        self.kube.apply([node_pod_manifest(p, self.ns, self.image, n) for n, p in self.pods.items()])
        self.kube.run(
            "-n", self.ns, "wait", "--for=condition=Ready", "pod", "-l", f"{LABEL_KEY}={LABEL_VALUE}",
            f"--timeout={timeout}s", timeout=timeout + 30,
        )

    def stop(self):
        if self.keep:
            print(f"\n--keep: node pods left running in namespace {self.ns}")
            return
        self.kube.run("delete", "ns", self.ns, "--wait=false", check=False)

    def sh(self, node: str, script: str, *args: str, timeout: float = 60) -> tuple[int, str]:
        """Run a POSIX sh script on the node (chroot into its root filesystem). Returns (exit code, stdout)."""
        cmd = ["chroot", "/host", "/bin/sh", "-c", script, "sh", *args]
        try:
            proc = self.kube.run("-n", self.ns, "exec", self.pods[node], "--", *cmd, check=False, timeout=timeout)
        except Exception as e:  # kubectl timed out
            return -1, str(e)
        return proc.returncode, proc.stdout.strip()


# Where a path's data is stored: prints one of
#   absent | tmpfs | encrypted <device> | plain <device> | other <source>
# "encrypted" means a dm-crypt layer is somewhere under the path's block device (lsblk -s lists the device and the
# devices it sits on). Symlinks are followed (e.g. /etc/rancher linked onto the encrypted volume).
STORAGE_OF = r"""
p=$(readlink -f "$1" 2>/dev/null) || p=$1
[ -e "$p" ] || { echo absent; exit 0; }
src=$(findmnt -no SOURCE -T "$p" | head -n1)
fstype=$(findmnt -no FSTYPE -T "$p" | head -n1)
case $fstype in tmpfs|ramfs) echo tmpfs; exit 0;; esac
dev=${src%%\[*}
case $dev in /dev/*) ;; *) echo "other $src"; exit 0;; esac
if lsblk -nso TYPE "$dev" 2>/dev/null | grep -qx crypt; then echo "encrypted $dev"; else echo "plain $dev"; fi
"""

# Active swap areas, one per line: "<device> encrypted|plain|other"
SWAP = r"""
swapon --noheadings --raw --show=NAME 2>/dev/null | while read -r d; do
  case $d in
    /dev/*) if lsblk -nso TYPE "$d" 2>/dev/null | grep -qx crypt; then echo "$d encrypted"; else echo "$d plain"; fi;;
    *) b=$(findmnt -no SOURCE -T "$d" | head -n1)
       if lsblk -nso TYPE "${b%%\[*}" 2>/dev/null | grep -qx crypt; then echo "$d encrypted"; else echo "$d plain"; fi;;
  esac
done
"""

# /etc/crypttab entries that name a key file (third field not none or -): prints "<name> <keyfile path>" per entry,
# never the file's contents. An entry with no key file asks for the passphrase at unlock time.
CRYPTTAB_KEYS = r"""
[ -f /etc/crypttab ] || exit 0
grep -v '^[[:space:]]*#' /etc/crypttab | while read -r name dev key rest; do
  [ -n "$name" ] || continue
  case $key in ''|none|-) ;; *) echo "$name $key";; esac
done
"""

# k3s secrets encryption, from the k3s CLI on a server node: prints Enabled, Disabled or unknown
SECRETS_ENCRYPTION = r"""
command -v k3s >/dev/null 2>&1 || { echo unknown; exit 0; }
s=$(k3s secrets-encrypt status 2>/dev/null | sed -n 's/^Encryption Status: *//p')
echo "${s:-unknown}"
"""
