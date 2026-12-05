import httpx

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import Config
from apiprobe.findings import Severity
from apiprobe.models import Endpoint, Parameter
from apiprobe.plugins.bfla import BflaPlugin

CFG = Config.model_validate(
    {
        "base_url": "http://target",
        "users": {"bob": {"username": "b@x.com", "password": "pb"}},
    }
)


def make(resp_for_management):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/identity/api/auth/login":
            return httpx.Response(200, json={"token": "tok-bob"})
        return resp_for_management(request)

    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(handler))
    auth = AuthManager(CFG, client)
    return client, auth


def test_applies_to_admin_path_only():
    plugin = BflaPlugin(["bob"])
    assert plugin.applies_to(Endpoint(method="GET", path="/management/users/all", requires_auth=True))
    assert plugin.applies_to(Endpoint(method="DELETE", path="/admin/videos/{id}", requires_auth=True))
    assert not plugin.applies_to(Endpoint(method="GET", path="/shop/products", requires_auth=True))
    assert not plugin.applies_to(Endpoint(method="GET", path="/admin/login", requires_auth=False))


def test_bfla_detected_on_200():
    client, auth = make(lambda req: httpx.Response(200, json={"users": []}))
    ep = Endpoint(method="GET", path="/management/users/all", requires_auth=True)
    findings = BflaPlugin(["bob"]).run(ep, client, auth)
    assert len(findings) == 1
    assert findings[0].title == "Broken Function Level Authorization (BFLA)"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].evidence["user"] == "bob"


def test_properly_protected_no_finding():
    client, auth = make(lambda req: httpx.Response(403, json={"message": "forbidden"}))
    ep = Endpoint(method="GET", path="/management/users/all", requires_auth=True)
    findings = BflaPlugin(["bob"]).run(ep, client, auth)
    assert findings == []


def test_path_param_substituted():
    seen_paths = []

    def handler(req):
        seen_paths.append(req.url.path)
        return httpx.Response(403, json={})

    client, auth = make(handler)
    ep = Endpoint(
        method="DELETE",
        path="/admin/videos/{video_id}",
        requires_auth=True,
        parameters=[Parameter(name="video_id", location="path")],
    )
    BflaPlugin(["bob"]).run(ep, client, auth)
    assert seen_paths == ["/admin/videos/1"]
