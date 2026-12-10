"""FRIDGE API authentication and bucket rules.

Credentials come from FRIDGE_API_USER and FRIDGE_API_PASSWORD (the stack's fridge_api_admin / fridge_api_password).
Without --api-url, the checks port-forward to deploy/fridge-api-server. TLS isn't verified (the API certificate is
usually private); these checks are about authorisation, not the certificate.
"""

import base64
import os
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
import uuid

import pytest

from fridgecheck.probes import wait_until
from fridgecheck.results import assert_none_unexpected

API_NS, API_DEPLOY, API_PORT = "fridge-api", "deploy/fridge-api-server", 8443


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Api:
    def __init__(self, base: str, user: str, password: str):
        self.base = base.rstrip("/")
        self.user, self.password = user, password
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE

    def code(self, method: str, path: str, auth=True, password=None, body=None, headers=None) -> int:
        req = urllib.request.Request(self.base + path, data=body, method=method, headers=headers or {})
        if auth:
            token = base64.b64encode(f"{self.user}:{password or self.password}".encode()).decode()
            req.add_header("Authorization", f"Basic {token}")
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except (urllib.error.URLError, OSError):
            return 0

    def upload(self, bucket: str, name: str, data: bytes) -> int:
        boundary = uuid.uuid4().hex
        body = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
            f"Content-Type: text/plain\r\n\r\n"
        ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
        return self.code("POST", f"/object/{bucket}/upload", body=body,
                         headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})


@pytest.fixture(scope="session")
def api(kube, opts):
    user, password = os.environ.get("FRIDGE_API_USER"), os.environ.get("FRIDGE_API_PASSWORD")
    if not (user and password):
        pytest.skip("set FRIDGE_API_USER and FRIDGE_API_PASSWORD to run the API checks")
    pf = None
    base = opts["api_url"]
    if not base:
        port = _free_port()
        pf = subprocess.Popen(
            [*kube.base, "-n", API_NS, "port-forward", API_DEPLOY, f"{port}:{API_PORT}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        base = f"https://127.0.0.1:{port}"
    a = Api(base, user, password)
    if not wait_until(lambda: a.code("GET", "/healthz", auth=False) == 200, timeout=60):
        if pf:
            pf.terminate()
        pytest.fail(f"FRIDGE API not reachable at {base}")
    yield a
    if pf:
        pf.terminate()
        pf.wait(timeout=10)


def _cls(code: int) -> str:
    return "2xx" if 200 <= code < 300 else str(code)


def test_api_authorisation(api, results):
    g = "api"
    obj = f"security-check/{int(time.time())}-{uuid.uuid4().hex[:6]}.txt"
    results.check("A1", g, "list ingress with no credentials", "401",
                  _cls(api.code("GET", "/object/list?bucket=ingress", auth=False)))
    results.check("A2", g, "list ingress with a wrong password", "401",
                  _cls(api.code("GET", "/object/list?bucket=ingress", password="wrong-" + uuid.uuid4().hex)))
    results.check("A3", g, "control: upload to ingress", "2xx", _cls(api.upload("ingress", obj, b"security check\n")))
    a4 = api.code("GET", f"/object/ingress/{obj}")
    results.check("A4", g, "read back from ingress (the API identity can't)", "DENIED",
                  "2xx" if 200 <= a4 < 300 else "DENIED", note=f"HTTP {a4}")
    a5 = api.upload("egress", obj, b"security check\n")
    results.check("A5", g, "upload straight to egress", "DENIED",
                  "2xx" if 200 <= a5 < 300 else "DENIED", note=f"HTTP {a5}")
    results.check("A6", g, "control: list egress", "2xx", _cls(api.code("GET", "/object/list?bucket=egress")))
    results.check("A7", g, "delete from ingress (allowed by design)", "2xx",
                  _cls(api.code("DELETE", f"/object/ingress/{obj}")), finding=True,
                  note="the TRE side can delete what it uploaded")
    assert_none_unexpected(results, g)
