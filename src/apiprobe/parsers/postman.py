import json
import re
from urllib.parse import parse_qsl

from apiprobe.models import Endpoint, Parameter

_BASE_RE = re.compile(r"^(\{\{[^}]+\}\}|https?://[^/?]+)")
_VAR_RE = re.compile(r"\{\{[^}]*\}\}")
_KEY_RE = re.compile(r'"([^"]+)"\s*:')


def _split_url(raw: str) -> tuple[str, str, str]:
    """'{{baseUrl}}/api/users/:id?x=1' -> (base, path, query)."""
    raw = raw.strip()
    m = _BASE_RE.match(raw)
    base = m.group(1) if m else ""
    rest = raw[len(base):]
    path, _, query = rest.partition("?")
    # :id and {{id}} -> {id}
    path = re.sub(r"/:(\w+)", r"/{\1}", path)
    path = re.sub(r"\{\{(\w+)\}\}", r"{\1}", path)
    return base, path or "/", query


def _body_params(body: dict | None) -> list[Parameter]:
    if not body:
        return []
    mode = body.get("mode")
    if mode == "raw":
        raw = body.get("raw", "")
        try:
            # Postman variables like {{id}} are often unquoted -> invalid JSON.
            # Replace them with 0, which is valid inside or outside quotes.
            data = json.loads(_VAR_RE.sub("0", raw))
        except (ValueError, TypeError):
            data = None
        if isinstance(data, dict):
            return [Parameter(name=k, location="body") for k in data]
        # Fallback: pull quoted keys straight from the raw text
        return [
            Parameter(name=k, location="body")
            for k in dict.fromkeys(_KEY_RE.findall(raw))
        ]
    elif mode in ("urlencoded", "formdata"):
        return [
            Parameter(name=f["key"], location="body")
            for f in body.get(mode, [])
            if f.get("key") and not f.get("disabled")
        ]
    return []


def _to_endpoint(item: dict, collection_auth: dict | None) -> Endpoint:
    req = item["request"]
    if isinstance(req, str):  # shorthand: request is just a URL
        req = {"method": "GET", "url": req}

    url = req.get("url", "")
    raw = url if isinstance(url, str) else url.get("raw", "")
    base, path, query = _split_url(raw)

    params: list[Parameter] = []
    for name in re.findall(r"\{(\w+)\}", path):
        params.append(Parameter(name=name, location="path", required=True))
    for name, _ in parse_qsl(query):
        params.append(Parameter(name=name, location="query"))
    params += _body_params(req.get("body"))

    auth = req.get("auth") or collection_auth
    has_auth_header = any(
        h.get("key", "").lower() == "authorization" for h in req.get("header", [])
    )
    requires_auth = has_auth_header or bool(auth and auth.get("type") != "noauth")

    return Endpoint(
        method=req.get("method", "GET").upper(),
        path=path,
        base_url=base,
        summary=item.get("name", ""),
        requires_auth=requires_auth,
        parameters=params,
    )


def _walk(items: list, auth: dict | None, out: list[Endpoint]) -> None:
    for item in items:
        if "item" in item:  # folder
            _walk(item["item"], item.get("auth") or auth, out)
        elif "request" in item:
            out.append(_to_endpoint(item, auth))


def parse_postman(collection: dict) -> list[Endpoint]:
    out: list[Endpoint] = []
    _walk(collection.get("item", []), collection.get("auth"), out)
    return out
