from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.findings import Finding, Severity
from apiprobe.models import Endpoint


class RateLimitPlugin:
    name = "rate-limit"

    def __init__(self, target_user: str, attempts: int = 10) -> None:
        self.target_user = target_user
        self.attempts = attempts

    def applies_to(self, endpoint: Endpoint) -> bool:
        return not endpoint.requires_auth and endpoint.method == "POST"

    def run(
        self, endpoint: Endpoint, client: ApiClient, auth: AuthManager
    ) -> list[Finding]:
        creds = auth.config.users[self.target_user]
        lc = auth.config.login
        statuses = []
        for i in range(self.attempts):
            resp = client.request(
                "POST",
                endpoint.path,
                json={
                    lc.username_field: creds.username,
                    lc.password_field: f"wrong_password_probe_{i}",
                },
            )
            statuses.append(resp.status_code)

        still_works = False
        try:
            auth.login(self.target_user)
            still_works = True
        except Exception:
            pass

        unique_statuses = set(statuses)
        if len(unique_statuses) == 1 and still_works:
            return [
                Finding(
                    plugin=self.name,
                    title="Missing Rate Limiting on Login",
                    severity=Severity.MEDIUM,
                    endpoint=endpoint.key,
                    description=(
                        f"{self.attempts} consecutive failed login attempts for '{self.target_user}' "
                        f"all returned the same status ({statuses[0]}), with no lockout or "
                        "throttling response (e.g. 429). This allows unlimited password-guessing "
                        "attempts against this account."
                    ),
                    evidence={"path": endpoint.path, "statuses": statuses, "account_still_usable": still_works},
                    remediation="Add rate limiting or account lockout after a small number of failed login attempts.",
                )
            ]
        return []
