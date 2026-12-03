from apiprobe.client import ApiClient
from apiprobe.config import Config


class AuthError(Exception):
    pass


class AuthManager:
    """Logs in as several named users (alice, bob...) and caches their tokens."""

    def __init__(self, config: Config, client: ApiClient) -> None:
        self.config = config
        self.client = client
        self._tokens: dict[str, str] = {}

    @property
    def users(self) -> list[str]:
        return list(self.config.users)

    def login(self, name: str) -> str:
        if name not in self.config.users:
            raise AuthError(f"Unknown user '{name}'. Known users: {self.users}")
        creds = self.config.users[name]
        lc = self.config.login
        try:
            resp = self.client.request(
                "POST",
                lc.path,
                json={lc.username_field: creds.username, lc.password_field: creds.password},
            )
        except Exception as exc:  # network errors, timeouts...
            raise AuthError(f"Login request for '{name}' failed: {exc}") from exc

        if resp.status_code != 200:
            raise AuthError(f"Login failed for '{name}': HTTP {resp.status_code}")
        try:
            token = resp.json().get(lc.token_field)
        except ValueError:
            token = None
        if not token:
            raise AuthError(
                f"Login for '{name}' returned no '{lc.token_field}' field in the response"
            )
        self._tokens[name] = token
        return token

    def token(self, name: str) -> str:
        """Cached token; logs in on first use."""
        if name not in self._tokens:
            self.login(name)
        return self._tokens[name]

    def headers(self, name: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(name)}"}

    def login_all(self) -> dict[str, str]:
        return {name: self.token(name) for name in self.users}
