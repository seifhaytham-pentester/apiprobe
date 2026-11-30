from apiprobe.models import Endpoint, Parameter

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def _resolve(spec: dict, node):
    """Follow local $ref pointers like #/components/schemas/User."""
    for _ in range(10):
        if not (isinstance(node, dict) and "$ref" in node):
            break
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        cur = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            cur = cur.get(part, {}) if isinstance(cur, dict) else {}
        node = cur
    return node if isinstance(node, dict) else {}


def _base_url(spec: dict) -> str:
    if spec.get("servers"):
        return spec["servers"][0].get("url", "")
    if "host" in spec:  # Swagger 2.0
        scheme = (spec.get("schemes") or ["https"])[0]
        return f"{scheme}://{spec['host']}{spec.get('basePath', '')}"
    return ""


def parse_openapi(spec: dict) -> list[Endpoint]:
    base_url = _base_url(spec)
    global_security = bool(spec.get("security"))
    endpoints: list[Endpoint] = []

    for path, raw_item in spec.get("paths", {}).items():
        item = _resolve(spec, raw_item)
        common_params = item.get("parameters", [])

        for method, raw_op in item.items():
            if method.lower() not in HTTP_METHODS:
                continue
            op = _resolve(spec, raw_op)
            params: dict[tuple[str, str], Parameter] = {}

            for p in common_params + op.get("parameters", []):
                p = _resolve(spec, p)
                if not p.get("name"):
                    continue
                loc = p.get("in", "query")
                schema = _resolve(spec, p.get("schema", {}))
                params[(p["name"], loc)] = Parameter(
                    name=p["name"],
                    location=loc,
                    required=bool(p.get("required")) or loc == "path",
                    type=schema.get("type", p.get("type", "string")),
                )

            body = _resolve(spec, op.get("requestBody", {}))
            json_body = body.get("content", {}).get("application/json")
            if json_body:
                schema = _resolve(spec, json_body.get("schema", {}))
                required = set(schema.get("required", []))
                for name, prop in schema.get("properties", {}).items():
                    prop = _resolve(spec, prop)
                    params[(name, "body")] = Parameter(
                        name=name,
                        location="body",
                        required=name in required,
                        type=prop.get("type", "string"),
                    )

            requires_auth = bool(op["security"]) if "security" in op else global_security
            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path=path,
                    base_url=base_url,
                    summary=op.get("summary", ""),
                    requires_auth=requires_auth,
                    parameters=list(params.values()),
                )
            )
    return endpoints
