import httpx

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import Config
from apiprobe.models import Endpoint, Parameter
from apiprobe.runner import scan_ownership

CFG = Config.model_validate(
    {
        "base_url": "http://target",
        "users": {
            "alice": {"username": "a@x.com", "password": "pa"},
            "bob": {"username": "b@x.com", "password": "pb"},
        },
    }
)

ENDPOINTS = [
    Endpoint(
        method="GET",
        path="/orders/{order_id}",
        requires_auth=True,
        parameters=[Parameter(name="order_id", location="path")],
    ),
    Endpoint(
        method="GET",
        path="/videos/{video_id}",
        requires_auth=True,
        parameters=[Parameter(name="video_id", location="path")],
    ),
    Endpoint(method="GET", path="/search", requires_auth=False, parameters=[]),
]

DB = {
    ("GET", "/orders/6"): {"order": {"id": 6}},
    ("GET", "/videos/3"): {"video": {"id": 3}},
}


def handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/identity/api/auth/login":
        import json

        body = json.loads(request.content)
        return httpx.Response(200, json={"token": f"tok-{body['email']}"})

    key = (request.method, request.url.path)
    body = DB.get(key)
    if body is None:
        return httpx.Response(404, json={})

    auth = request.headers.get("authorization", "")
    if "/orders/" in request.url.path:
        return httpx.Response(200, json=body)
    if auth == "Bearer tok-a@x.com":
        return httpx.Response(200, json=body)
    return httpx.Response(403, json={"message": "forbidden"})


def make():
    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(handler))
    auth = AuthManager(CFG, client)
    return client, auth


def test_finds_vulnerable_endpoint_and_skips_safe_one():
    client, auth = make()
    owned_ids = {"order_id": {"alice": 6}, "video_id": {"alice": 3}}
    findings = scan_ownership(ENDPOINTS, owned_ids, auth, client)
    assert len(findings) == 1
    assert findings[0].endpoint == "GET /orders/{order_id}"
    assert findings[0].title == "Missing Authentication"


def test_no_known_ids_means_no_findings():
    client, auth = make()
    findings = scan_ownership(ENDPOINTS, {}, auth, client)
    assert findings == []


def test_endpoint_without_path_param_skipped():
    client, auth = make()
    findings = scan_ownership(
        [Endpoint(method="GET", path="/dashboard", requires_auth=True, parameters=[])],
        {"order_id": {"alice": 6}},
        auth,
        client,
    )
    assert findings == []


def test_scan_bfla_finds_admin_endpoint_open_to_ordinary_user():
    from apiprobe.runner import scan_bfla

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/identity/api/auth/login":
            import json

            body = json.loads(request.content)
            return httpx.Response(200, json={"token": f"tok-{body['email']}"})
        if request.url.path == "/management/users/all":
            return httpx.Response(200, json={"users": []})
        return httpx.Response(404, json={})

    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(handler))
    auth = AuthManager(CFG, client)
    eps = [Endpoint(method="GET", path="/management/users/all", requires_auth=True)]
    findings = scan_bfla(eps, ["alice", "bob"], auth, client)
    assert len(findings) == 1
    assert findings[0].title == "Broken Function Level Authorization (BFLA)"
