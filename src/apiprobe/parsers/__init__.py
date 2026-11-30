import json
from pathlib import Path

import yaml

from apiprobe.models import Endpoint
from apiprobe.parsers.openapi import parse_openapi
from apiprobe.parsers.postman import parse_postman


def _merge_duplicates(endpoints: list[Endpoint]) -> list[Endpoint]:
    """Same METHOD + path appearing many times -> one endpoint with merged params."""
    merged: dict[str, Endpoint] = {}
    for ep in endpoints:
        first = merged.get(ep.key)
        if first is None:
            merged[ep.key] = ep
            continue
        seen = {(p.name, p.location) for p in first.parameters}
        for p in ep.parameters:
            if (p.name, p.location) not in seen:
                first.parameters.append(p)
                seen.add((p.name, p.location))
        first.requires_auth = first.requires_auth or ep.requires_auth
    return list(merged.values())


def load_endpoints(path: str | Path) -> list[Endpoint]:
    """Read a Postman Collection or OpenAPI file and return normalized endpoints."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(text) if path.suffix in (".yaml", ".yml") else json.loads(text)

    if not isinstance(data, dict):
        raise ValueError("Unsupported file: expected a JSON/YAML object")

    # Postman API exports wrap the collection: {"collection": {...}}
    if isinstance(data.get("collection"), dict):
        data = data["collection"]

    if "openapi" in data or "swagger" in data:
        return _merge_duplicates(parse_openapi(data))
    if "item" in data and "info" in data:
        return _merge_duplicates(parse_postman(data))
    raise ValueError("Unknown format: not OpenAPI/Swagger and not a Postman Collection")
