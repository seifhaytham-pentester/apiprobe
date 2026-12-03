from typing import Protocol

from apiprobe.auth import AuthManager
from apiprobe.client import ApiClient
from apiprobe.findings import Finding
from apiprobe.models import Endpoint


class Plugin(Protocol):
    name: str

    def applies_to(self, endpoint: Endpoint) -> bool:
        ...

    def run(
        self, endpoint: Endpoint, client: ApiClient, auth: AuthManager
    ) -> list[Finding]:
        ...
