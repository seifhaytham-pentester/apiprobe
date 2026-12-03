"""
Runs the broken-auth/BOLA plugin against every endpoint that has a path
parameter and requires auth. Instead of a human supplying one concrete
resource id, we substitute a known value for each path parameter from a
small pool of ids-to-try, using whichever user "owns" that id.

owned_ids: {"order_id": {"alice": 6, "bob": 7}, "video_id": {"alice": 3}}
  -> for an endpoint like /orders/{order_id}, we try it once per user that
     has a known id for that parameter, treating that user as the owner
     and every *other* configured user as the "other" to test against.
"""
from itertools import product

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.findings import Finding
from apiprobe.models import Endpoint
from apiprobe.plugins.broken_auth import BrokenAuthPlugin


def _fill_path(path: str, values: dict[str, str]) -> str | None:
    try:
        return path.format(**values)
    except KeyError:
        return None  # a param in the path has no known value -> skip


def scan_ownership(
    endpoints: list[Endpoint],
    owned_ids: dict[str, dict[str, object]],
    auth: AuthManager,
    client: ApiClient,
) -> list[Finding]:
    findings: list[Finding] = []
    all_users = auth.users

    for ep in endpoints:
        if not (ep.requires_auth and "{" in ep.path):
            continue
        path_param_names = [p.name for p in ep.parameters if p.location == "path"]
        if not path_param_names:
            continue
        if len(path_param_names) != 1:
            continue
        (param,) = path_param_names
        owners_for_param = owned_ids.get(param, {})

        for owner, other in product(owners_for_param, all_users):
            if owner == other:
                continue
            resource_path = _fill_path(ep.path, {param: str(owners_for_param[owner])})
            if resource_path is None:
                continue
            plugin = BrokenAuthPlugin(resource_path=resource_path, owner_user=owner, other_user=other)
            findings.extend(plugin.run(ep, client, auth))
            break

    seen = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.endpoint, f.title, f.evidence.get("path"))
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
