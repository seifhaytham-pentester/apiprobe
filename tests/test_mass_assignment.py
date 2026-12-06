import httpx

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import Config
from apiprobe.findings import Severity
from apiprobe.models import Endpoint
from apiprobe.plugins.mass_assignment import MassAssignmentPlugin

CFG = Config.model_validate({"base_url": "http://target", "users": {}})

SIGNUP_EP = Endpoint(method="POST", path="/identity/api/auth/signup", requires_auth=False)
BASE_BODY = {"name": "Schema Test", "email": "t@test.com", "number": "0100000000", "password": "p"}
UNIQUE = ["email", "number"]


def make(accepts_extra: bool, enforce_unique: bool = False):
    seen_numbers = set()

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content)
        if enforce_unique:
            if body["number"] in seen_numbers:
                return httpx.Response(403, json={"message": "Number already registered"})
            seen_numbers.add(body["number"])
        has_extra = "role" in body or "is_admin" in body
        if has_extra and not accepts_extra:
            return httpx.Response(400, json={"message": "unknown field"})
        return httpx.Response(200, json={"message": "ok"})

    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(handler))
    auth = AuthManager(CFG, client)
    return client, auth


def test_applies_to_unauth_post_only():
    plugin = MassAssignmentPlugin(BASE_BODY, unique_fields=UNIQUE)
    assert plugin.applies_to(SIGNUP_EP) is True
    assert plugin.applies_to(Endpoint(method="GET", path="/x", requires_auth=False)) is False
    assert plugin.applies_to(Endpoint(method="POST", path="/x", requires_auth=True)) is False


def test_detects_acceptance_of_extra_fields():
    client, auth = make(accepts_extra=True)
    plugin = MassAssignmentPlugin(BASE_BODY, unique_fields=UNIQUE)
    findings = plugin.run(SIGNUP_EP, client, auth)
    assert len(findings) == 1
    assert findings[0].title == "Weak Schema Validation (Mass Assignment Acceptance)"
    assert findings[0].severity == Severity.MEDIUM


def test_no_finding_when_extra_fields_rejected():
    client, auth = make(accepts_extra=False)
    plugin = MassAssignmentPlugin(BASE_BODY, unique_fields=UNIQUE)
    findings = plugin.run(SIGNUP_EP, client, auth)
    assert findings == []


def test_multiple_unique_fields_avoid_collision():
    client, auth = make(accepts_extra=True, enforce_unique=True)
    plugin = MassAssignmentPlugin(BASE_BODY, unique_fields=UNIQUE)
    findings = plugin.run(SIGNUP_EP, client, auth)
    assert len(findings) == 1


def test_single_unique_field_insufficient_when_server_also_checks_number():
    client, auth = make(accepts_extra=True, enforce_unique=True)
    plugin = MassAssignmentPlugin(BASE_BODY, unique_fields=["email"])
    findings = plugin.run(SIGNUP_EP, client, auth)
    assert findings == []


def test_baseline_failure_returns_no_finding():
    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(
        lambda req: httpx.Response(500, json={})
    ))
    auth = AuthManager(CFG, client)
    findings = MassAssignmentPlugin(BASE_BODY, unique_fields=UNIQUE).run(SIGNUP_EP, client, auth)
    assert findings == []
