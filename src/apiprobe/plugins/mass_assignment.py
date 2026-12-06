import time

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.findings import Finding, Severity
from apiprobe.models import Endpoint

DEFAULT_EXTRA_FIELDS = {
    "role": "admin",
    "is_admin": True,
    "available_credit": 999999,
    "balance": 999999,
    "isVerified": True,
}


class MassAssignmentPlugin:
    name = "mass-assignment"

    def __init__(
        self,
        base_body: dict,
        extra_fields: dict | None = None,
        unique_fields: list[str] | None = None,
    ) -> None:
        self.base_body = base_body
        self.extra_fields = extra_fields or DEFAULT_EXTRA_FIELDS
        self.unique_fields = unique_fields or []

    def applies_to(self, endpoint: Endpoint) -> bool:
        return (not endpoint.requires_auth) and endpoint.method in ("POST", "PUT", "PATCH")

    def _body_with(self, suffix: str) -> dict:
        body = dict(self.base_body)
        for field in self.unique_fields:
            if field not in body:
                continue
            value = body[field]
            if "@" in value:
                body[field] = value.replace("@", f"+{suffix}@", 1)
            else:
                body[field] = (value + suffix)[-15:]
        return body

    def run(
        self, endpoint: Endpoint, client: ApiClient, auth: AuthManager
    ) -> list[Finding]:
        base_ms = str(int(time.time() * 1000))
        baseline_body = self._body_with(base_ms[-8:] + "1")
        extra_body = {**self._body_with(base_ms[-8:] + "2"), **self.extra_fields}

        baseline = client.request(endpoint.method, endpoint.path, json=baseline_body)
        if not (200 <= baseline.status_code < 300):
            return []

        extra = client.request(endpoint.method, endpoint.path, json=extra_body)
        if 200 <= extra.status_code < 300:
            return [
                Finding(
                    plugin=self.name,
                    title="Weak Schema Validation (Mass Assignment Acceptance)",
                    severity=Severity.MEDIUM,
                    endpoint=endpoint.key,
                    description=(
                        f"{endpoint.method} {endpoint.path} accepted a request body containing "
                        f"unexpected extra fields ({', '.join(self.extra_fields)}) with the same "
                        f"success status ({extra.status_code}) as a normal request, instead of "
                        "rejecting unknown fields. This does not prove the extra fields were "
                        "applied, but shows no schema validation is enforced."
                    ),
                    evidence={
                        "path": endpoint.path,
                        "baseline_status": baseline.status_code,
                        "extra_fields_status": extra.status_code,
                        "extra_fields_tried": list(self.extra_fields),
                    },
                    remediation="Reject requests containing fields outside an explicit allowlist for this endpoint.",
                )
            ]
        return []
