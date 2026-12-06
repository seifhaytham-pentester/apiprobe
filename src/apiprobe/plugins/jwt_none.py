import base64
import json

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.findings import Finding, Severity
from apiprobe.models import Endpoint


def _b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forge_alg_none(token: str) -> str:
    """Take a real JWT and return an alg:none version with the same payload."""
    _header_b64, payload_b64, _sig_b64 = token.split(".")
    forged_header = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    return f"{forged_header}.{payload_b64}."


class JwtNonePlugin:
    name = "jwt-alg-none"

    def __init__(self, probe_user: str, probe_path: str) -> None:
        self.probe_user = probe_user
        self.probe_path = probe_path

    def applies_to(self, endpoint: Endpoint) -> bool:
        return endpoint.requires_auth

    def run(
        self, endpoint: Endpoint, client: ApiClient, auth: AuthManager
    ) -> list[Finding]:
        real_token = auth.token(self.probe_user)

        unauth = client.request("GET", self.probe_path)
        if unauth.status_code == 200:
            return []  # already covered by the broken-auth plugin

        forged = forge_alg_none(real_token)
        resp = client.request("GET", self.probe_path, token=forged)
        if resp.status_code == 200:
            return [
                Finding(
                    plugin=self.name,
                    title="JWT Signature Not Verified (alg:none accepted)",
                    severity=Severity.CRITICAL,
                    endpoint=endpoint.key,
                    description=(
                        f"{self.probe_path} accepted a JWT with its header changed to "
                        '{"alg":"none"} and its signature removed, reusing the real payload '
                        f"of a valid token for '{self.probe_user}'. The server does not verify "
                        "the token signature for this algorithm, so anyone who knows a valid "
                        "user's identifier (e.g. email) can forge a token for that user without "
                        "any password or secret key."
                    ),
                    evidence={"path": self.probe_path, "status": resp.status_code},
                    remediation=(
                        "Explicitly reject 'none' and reject any JWT whose algorithm does not "
                        "match the one configured for verification (do not trust the alg header)."
                    ),
                )
            ]
        return []
