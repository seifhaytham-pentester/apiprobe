import httpx
import pytest

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import Config
from apiprobe.findings import Severity
from apiprobe.models import Endpoint
from apiprobe.plugins.broken_auth import BrokenAuthPlugin

CFG = Config.model_validate(
    {
        "base_url": "http://target",
        "users": {
            "alice": {"username": "a@x.com", "password": "pa"},
            "bob": {"username": "b@x.com", "password": "pb"},
        },
    }
)

ORDER = {"order": {"id": 6, "user": "alice"}}
EP = Endpoint(method="GET", path="/orders/{order_id}", requires_auth=True)


def make(order_handler):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/identity/api/auth/login":
            import json

            body = json.loads(request.content)
            return httpx.Response(200, json={"token": f"tok-{body['email']}"})
        return order_handler(request)

    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(handler))
    auth = AuthManager(CFG, client)
    return client, auth


def test_applies_to_only_path_param_auth_endpoints():
    plugin = BrokenAuthPlugin("/x/6", "alice", "bob")
    assert plugin.applies_to(EP) is True
    assert plugin.applies_to(Endpoint(method="GET", path="/orders", requires_auth=True)) is False
    assert plugin.applies_to(Endpoint(method="GET", path="/orders/{id}", requires_auth=False)) is False


def test_missing_authentication_detected():
    def order_handler(req):
        return httpx.Response(200, json=ORDER)

    client, auth = make(order_handler)
    plugin = BrokenAuthPlugin("/orders/6", "alice", "bob")
    findings = plugin.run(EP, client, auth)
    assert len(findings) == 1
    assert findings[0].title == "Missing Authentication"
    assert findings[0].severity == Severity.CRITICAL


def test_bola_detected_when_auth_required_but_not_ownership():
    def order_handler(req):
        auth_header = req.headers.get("authorization", "")
        if not auth_header:
            return httpx.Response(401, json={"message": "no token"})
        return httpx.Response(200, json=ORDER)

    client, auth = make(order_handler)
    plugin = BrokenAuthPlugin("/orders/6", "alice", "bob")
    findings = plugin.run(EP, client, auth)
    assert len(findings) == 1
    assert findings[0].title.startswith("Broken Object Level Authorization")
    assert findings[0].severity == Severity.HIGH


def test_properly_protected_endpoint_no_finding():
    def order_handler(req):
        auth_header = req.headers.get("authorization", "")
        if auth_header == "Bearer tok-a@x.com":
            return httpx.Response(200, json=ORDER)
        return httpx.Response(403, json={"message": "forbidden"})

    client, auth = make(order_handler)
    plugin = BrokenAuthPlugin("/orders/6", "alice", "bob")
    findings = plugin.run(EP, client, auth)
    assert findings == []


def test_baseline_fails_returns_no_finding():
    def order_handler(req):
        return httpx.Response(404, json={})

    client, auth = make(order_handler)
    plugin = BrokenAuthPlugin("/orders/6", "alice", "bob")
    findings = plugin.run(EP, client, auth)
    assert findings == []
