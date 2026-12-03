from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.findings import Finding, Severity
from apiprobe.models import Endpoint


class BrokenAuthPlugin:
    name = "broken-auth"

    def __init__(self, resource_path: str, owner_user: str, other_user: str) -> None:
        self.resource_path = resource_path
        self.owner_user = owner_user
        self.other_user = other_user

    def applies_to(self, endpoint: Endpoint) -> bool:
        return endpoint.requires_auth and "{" in endpoint.path

    def run(
        self, endpoint: Endpoint, client: ApiClient, auth: AuthManager
    ) -> list[Finding]:
        baseline = client.request("GET", self.resource_path, token=auth.token(self.owner_user))
        if baseline.status_code != 200:
            return []
        baseline_body = _safe_json(baseline)

        no_token = client.request("GET", self.resource_path)
        if no_token.status_code == 200 and _safe_json(no_token) == baseline_body:
            return [
                Finding(
                    plugin=self.name,
                    title="Missing Authentication",
                    severity=Severity.CRITICAL,
                    endpoint=endpoint.key,
                    description=(
                        f"{self.resource_path} returned HTTP 200 with the owner's data "
                        "even with no Authorization header. No authentication is enforced "
                        "at all for this endpoint."
                    ),
                    evidence={"path": self.resource_path, "status": no_token.status_code},
                    remediation="Require and validate a bearer token before returning this resource.",
                )
            ]

        other_token = auth.token(self.other_user)
        other_resp = client.request("GET", self.resource_path, token=other_token)
        if other_resp.status_code == 200 and _safe_json(other_resp) == baseline_body:
            return [
                Finding(
                    plugin=self.name,
                    title="Broken Object Level Authorization (BOLA/IDOR)",
                    severity=Severity.HIGH,
                    endpoint=endpoint.key,
                    description=(
                        f"{self.resource_path} belongs to '{self.owner_user}' but was returned "
                        f"in full to a valid, authenticated '{self.other_user}' token."
                    ),
                    evidence={"path": self.resource_path, "status": other_resp.status_code},
                    remediation="Verify the authenticated user owns the requested resource before returning it.",
                )
            ]
        return []


def _safe_json(resp) -> object:
    try:
        return resp.json()
    except ValueError:
        return resp.text
