import httpx
import pytest

from apiprobe.auth import AuthError, AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import Config

CFG = Config.model_validate(
    {
        "base_url": "http://target/",
        "users": {
            "alice": {"username": "a@x.com", "password": "pa"},
            "bob": {"username": "b@x.com", "password": "pb"},
        },
    }
)


def make_manager(handler):
    client = ApiClient(CFG.base_url, transport=httpx.MockTransport(handler))
    return AuthManager(CFG, client)


def good_handler(request: httpx.Request) -> httpx.Response:
    assert request.url.path == "/identity/api/auth/login"
    import json

    body = json.loads(request.content)
    return httpx.Response(200, json={"token": f"tok-{body['email']}", "type": "Bearer"})


def test_base_url_slash_stripped():
    assert CFG.base_url == "http://target"


def test_login_and_cache():
    calls = []

    def handler(req):
        calls.append(1)
        return good_handler(req)

    m = make_manager(handler)
    assert m.token("alice") == "tok-a@x.com"
    assert m.token("alice") == "tok-a@x.com"
    assert len(calls) == 1  # second call used the cache


def test_two_users_have_different_tokens():
    m = make_manager(good_handler)
    tokens = m.login_all()
    assert tokens["alice"] != tokens["bob"]
    assert m.headers("bob") == {"Authorization": "Bearer tok-b@x.com"}


def test_wrong_password():
    m = make_manager(lambda req: httpx.Response(401, json={"message": "Invalid"}))
    with pytest.raises(AuthError, match="HTTP 401"):
        m.login("alice")


def test_missing_token_field():
    m = make_manager(lambda req: httpx.Response(200, json={"message": "ok"}))
    with pytest.raises(AuthError, match="no 'token'"):
        m.login("alice")


def test_non_json_response():
    m = make_manager(lambda req: httpx.Response(200, text="<html>"))
    with pytest.raises(AuthError):
        m.login("alice")


def test_unknown_user():
    m = make_manager(good_handler)
    with pytest.raises(AuthError, match="Unknown user"):
        m.login("eve")
