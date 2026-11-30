from pathlib import Path

from apiprobe.parsers import load_endpoints

DATA = Path(__file__).parent / "data"


def test_openapi():
    eps = {e.key: e for e in load_endpoints(DATA / "sample_openapi.json")}
    assert set(eps) == {"POST /login", "GET /orders/{id}", "DELETE /orders/{id}"}
    assert eps["POST /login"].requires_auth is False
    assert eps["GET /orders/{id}"].requires_auth is True
    login_params = {p.name: p for p in eps["POST /login"].parameters}
    assert login_params["email"].required is True
    assert login_params["password"].location == "body"
    assert eps["GET /orders/{id}"].parameters[0].location == "path"


def test_postman():
    eps = {e.key: e for e in load_endpoints(DATA / "sample_postman.json")}
    assert "POST /identity/api/auth/login" in eps
    assert eps["POST /identity/api/auth/login"].requires_auth is False
    veh = eps["GET /vehicles/{vehicleId}/location"]
    assert veh.requires_auth is True  # inherited from collection
    assert veh.base_url == "{{baseUrl}}"
    names = {(p.name, p.location) for p in veh.parameters}
    assert names == {("vehicleId", "path"), ("lang", "query")}
