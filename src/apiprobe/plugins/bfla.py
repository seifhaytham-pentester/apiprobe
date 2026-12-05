from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.findings import Finding, Severity
from apiprobe.models import Endpoint

DEFAULT_KEYWORDS = ("admin", "management", "manage", "internal", "staff")


class BflaPlugin:
    name = "bfla"

    def __init__(
        self,
        ordinary_users: list[str],
        keywords: tuple[str, ...] = DEFAULT_KEYWORDS,
        allow_unsafe_methods: bool = False,
    ) -> None:
        self.ordinary_users = ordinary_users
        self.keywords = tuple(k.lower() for k in keywords)
        self.allow_unsafe_methods = allow_unsafe_methods

    def applies_to(self, endpoint: Endpoint) -> bool:
        if not endpoint.requires_auth:
            return False
        path_lower = endpoint.path.lower()
        return any(kw in path_lower for kw in self.keywords)

    def run(
        self, endpoint: Endpoint, client: ApiClient, auth: AuthManager
    ) -> list[Finding]:
        path = endpoint.path
        for p in endpoint.parameters:
            if p.location == "path":
                path = path.replace("{" + p.name + "}", "1")

        method = endpoint.method if self.allow_unsafe_methods else "GET"
        note = "" if method == endpoint.method else f" (tested safely with GET instead of {endpoint.method})"

        for user in self.ordinary_users:
            resp = client.request(method, path, token=auth.token(user))
            if 200 <= resp.status_code < 300:
                return [
                    Finding(
                        plugin=self.name,
                        title="Broken Function Level Authorization (BFLA)",
                        severity=Severity.HIGH,
                        endpoint=endpoint.key,
                        description=(
                            f"{endpoint.method} {path} looks like a privileged/admin endpoint "
                            f"but {method} returned HTTP {resp.status_code} for ordinary user "
                            f"'{user}'{note}."
                        ),
                        evidence={"path": path, "status": resp.status_code, "user": user, "method_used": method},
                        remediation="Enforce a role/permission check on this endpoint, independent of authentication.",
                    )
                ]
        return []
