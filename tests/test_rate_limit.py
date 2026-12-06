import httpx

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import Config
from apiprobe.findings import Severity
from apiprobe.models import Endpoint
from apiprobe.plugins.rate_limit import RateLimitPlugin

CFG = Config.model_validate(
    {"base_url": "http://target", "users": {"alice": {"username": "a@x.com", "password": "correct"}}}
)
EP = Endpoint(method="POST", path="/identity/api/auth/login", requires_auth=False)


def make(limited_after: int | None):
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content)
        if body["password"] == "correct":
            return httpx.Response(200, json={"token": "tok"})
        calls["n"] += 1
        if limited_after is not None and calls["n"] > limited_after:
            return httpx.Response(429, json={"message": "too many attempts"})
        return httpx.Response(401, json={"message": "invalid"})

    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(handler))
    auth = AuthManager(CFG, client)
    return client, auth


def test_applies_to_unauth_post_only():
    plugin = RateLimitPlugin("alice")
    assert plugin.applies_to(EP) is True
    assert plugin.applies_to(Endpoint(method="GET", path="/x", requires_auth=False)) is False
    assert plugin.applies_to(Endpoint(method="POST", path="/x", requires_auth=True)) is False


def test_detects_missing_rate_limit():
    client, auth = make(limited_after=None)
    plugin = RateLimitPlugin("alice", attempts=10)
    findings = plugin.run(EP, client, auth)
    assert len(findings) == 1
    assert findings[0].title == "Missing Rate Limiting on Login"
    assert findings[0].severity == Severity.MEDIUM
    assert len(findings[0].evidence["statuses"]) == 10


def test_no_finding_when_rate_limited():
    client, auth = make(limited_after=5)
    plugin = RateLimitPlugin("alice", attempts=10)
    findings = plugin.run(EP, client, auth)
    assert findings == []


def test_no_finding_if_account_breaks_after_probe():
    def handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content)
        if body["password"] == "correct":
            return httpx.Response(403, json={"message": "locked"})
        return httpx.Response(401, json={"message": "invalid"})

    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(handler))
    auth = AuthManager(CFG, client)
    findings = RateLimitPlugin("alice", attempts=5).run(EP, client, auth)
    assert findings == []
