import base64
import json

import httpx

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import Config
from apiprobe.findings import Severity
from apiprobe.models import Endpoint
from apiprobe.plugins.jwt_none import JwtNonePlugin, forge_alg_none

CFG = Config.model_validate(
    {"base_url": "http://target", "users": {"alice": {"username": "a@x.com", "password": "pa"}}}
)

EP = Endpoint(method="GET", path="/dashboard", requires_auth=True)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def real_looking_token() -> str:
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps({"sub": "a@x.com", "role": "user"}).encode())
    return f"{header}.{payload}.fakesignaturebytes"


def test_forge_alg_none_keeps_payload_changes_header():
    real = real_looking_token()
    forged = forge_alg_none(real)
    h, p, s = forged.split(".")
    assert s == ""
    header = json.loads(base64.urlsafe_b64decode(h + "=="))
    assert header == {"alg": "none", "typ": "JWT"}
    assert p == real.split(".")[1]


def make(vulnerable: bool):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/identity/api/auth/login":
            return httpx.Response(200, json={"token": real_looking_token()})
        auth = request.headers.get("authorization", "")
        if not auth:
            return httpx.Response(401, json={"message": "no token"})
        if auth == f"Bearer {real_looking_token()}":
            return httpx.Response(200, json={"name": "Alice"})
        if vulnerable:
            return httpx.Response(200, json={"name": "Alice"})
        return httpx.Response(401, json={"message": "invalid signature"})

    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(handler))
    auth = AuthManager(CFG, client)
    return client, auth


def test_detects_vulnerable_server():
    client, auth = make(vulnerable=True)
    plugin = JwtNonePlugin(probe_user="alice", probe_path="/dashboard")
    findings = plugin.run(EP, client, auth)
    assert len(findings) == 1
    assert findings[0].title == "JWT Signature Not Verified (alg:none accepted)"
    assert findings[0].severity == Severity.CRITICAL


def test_no_finding_when_server_rejects_forged_token():
    client, auth = make(vulnerable=False)
    plugin = JwtNonePlugin(probe_user="alice", probe_path="/dashboard")
    findings = plugin.run(EP, client, auth)
    assert findings == []


def test_skips_when_endpoint_has_no_auth_at_all():
    client = ApiClient(
        CFG.base_url,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"token": real_looking_token()})
            if req.url.path == "/identity/api/auth/login"
            else httpx.Response(200, json={"name": "Alice"})
        ),
    )
    auth = AuthManager(CFG, client)
    plugin = JwtNonePlugin(probe_user="alice", probe_path="/dashboard")
    findings = plugin.run(EP, client, auth)
    assert findings == []
