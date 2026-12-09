"""Thin wrapper around kubectl, so the checks need nothing but kubectl and a kubeconfig."""

import json
import subprocess


class KubectlError(RuntimeError):
    pass


class Kubectl:
    def __init__(self, kubeconfig: str | None = None, context: str | None = None):
        self.base = ["kubectl"]
        if kubeconfig:
            self.base += ["--kubeconfig", kubeconfig]
        if context:
            self.base += ["--context", context]

    def run(
        self,
        *args: str,
        input: str | None = None,
        check: bool = True,
        timeout: float = 120,
    ) -> subprocess.CompletedProcess:
        proc = subprocess.run(
            [*self.base, *args],
            input=input,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if check and proc.returncode != 0:
            raise KubectlError(
                f"kubectl {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}"
            )
        return proc

    def out(self, *args: str, **kw) -> str:
        return self.run(*args, **kw).stdout

    def json(self, *args: str, **kw):
        return json.loads(self.out(*args, "-o", "json", **kw))

    def apply(self, manifest: dict | list, *extra: str, check: bool = True):
        docs = manifest if isinstance(manifest, list) else [manifest]
        body = {"apiVersion": "v1", "kind": "List", "items": docs}
        return self.run("apply", *extra, "-f", "-", input=json.dumps(body), check=check)

    def exec_rc(self, namespace: str, pod: str, *cmd: str, timeout: float = 30) -> int:
        """Run a command in a pod; return its exit code (or -1 if kubectl itself timed out)."""
        try:
            return self.run(
                "-n", namespace, "exec", pod, "--", *cmd, check=False, timeout=timeout
            ).returncode
        except subprocess.TimeoutExpired:
            return -1

    def exec_out(self, namespace: str, pod: str, *cmd: str, timeout: float = 30) -> str:
        try:
            return self.run(
                "-n", namespace, "exec", pod, "--", *cmd, check=False, timeout=timeout
            ).stdout
        except subprocess.TimeoutExpired:
            return ""

    def can_i(self, verb: str, resource: str, namespace: str, as_user: str) -> bool:
        proc = self.run(
            "auth", "can-i", verb, resource, "-n", namespace, "--as", as_user, check=False
        )
        return proc.stdout.strip() == "yes"
