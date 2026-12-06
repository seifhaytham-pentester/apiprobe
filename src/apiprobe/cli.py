import typer

from apiprobe import __version__
from apiprobe.auth import AuthError, AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import load_config
from apiprobe.models import Endpoint
from apiprobe.parsers import load_endpoints
from apiprobe.plugins.broken_auth import BrokenAuthPlugin
from apiprobe.plugins.jwt_none import JwtNonePlugin
from apiprobe.plugins.mass_assignment import MassAssignmentPlugin
from apiprobe.plugins.rate_limit import RateLimitPlugin
from apiprobe.report import render_report
from apiprobe.runner import scan_bfla, scan_ownership

app = typer.Typer(help="APIProbe - automated API security testing.")


@app.callback()
def main() -> None:
    """APIProbe - use only on targets you are authorized to test."""


@app.command()
def parse(file: str = typer.Argument(..., help="Postman Collection or OpenAPI file")):
    """List the endpoints found in a file."""
    endpoints = load_endpoints(file)
    typer.echo(f"Found {len(endpoints)} endpoints\n")
    for ep in endpoints:
        lock = "auth" if ep.requires_auth else "open"
        names = ", ".join(f"{p.name}({p.location})" for p in ep.parameters) or "-"
        typer.echo(f"{ep.method:<7} {ep.path:<35} [{lock}]  {names}")


@app.command("login-check")
def login_check(config: str = typer.Option("config.yaml", help="Path to config file")):
    """Log in as every configured user and report success."""
    try:
        cfg = load_config(config)
    except FileNotFoundError as exc:
        typer.echo(f"[ERROR] {exc}")
        raise typer.Exit(code=1)
    failed = False
    with ApiClient(cfg.base_url) as client:
        auth = AuthManager(cfg, client)
        for name in auth.users:
            try:
                token = auth.token(name)
                typer.echo(f"[OK]   {name}: token {token[:12]}... ({len(token)} chars)")
            except AuthError as exc:
                failed = True
                typer.echo(f"[FAIL] {name}: {exc}")
    if failed:
        raise typer.Exit(code=1)


@app.command("check-ownership")
def check_ownership(
    path: str = typer.Argument(..., help="Concrete resource path, e.g. /workshop/api/shop/orders/6"),
    owner: str = typer.Option(..., help="Name of the user (from config.yaml) who owns this resource"),
    other: str = typer.Option(..., help="Name of a different user to test against"),
    config: str = typer.Option("config.yaml", help="Path to config file"),
):
    """Check one resource path for Missing Authentication / BOLA (OWASP API1 & API2)."""
    cfg = load_config(config)
    endpoint = Endpoint(method="GET", path=path, requires_auth=True)
    plugin = BrokenAuthPlugin(resource_path=path, owner_user=owner, other_user=other)
    with ApiClient(cfg.base_url) as client:
        auth = AuthManager(cfg, client)
        findings = plugin.run(endpoint, client, auth)
    if not findings:
        typer.echo(f"[OK] No issue found for {path} (or baseline request as '{owner}' failed).")
        return
    for f in findings:
        typer.echo(f"[{f.severity.value.upper()}] {f.title}")
        typer.echo(f"  {f.description}")
        typer.echo(f"  Remediation: {f.remediation}")


@app.command()
def scan(
    file: str = typer.Argument(..., help="Postman Collection or OpenAPI file"),
    ids: list[str] = typer.Option(
        ...,
        "--id",
        help="Known resource id as param_name:user:id, e.g. --id order_id:alice:6 (repeatable)",
    ),
    config: str = typer.Option("config.yaml", help="Path to config file"),
    allow_unsafe_methods: bool = typer.Option(
        False,
        "--allow-unsafe-methods",
        help="For BFLA, send the endpoint's real method (DELETE/POST/PUT) instead of a safe GET "
        "probe. This can modify or delete real data on the target. Off by default.",
    ),
):
    """Scan every endpoint for Missing Authentication / BOLA / BFLA."""
    cfg = load_config(config)
    endpoints = load_endpoints(file)

    owned_ids: dict[str, dict[str, str]] = {}
    for item in ids:
        try:
            param, user, value = item.split(":", 2)
        except ValueError:
            typer.echo(f"[ERROR] --id must look like param_name:user:id, got '{item}'")
            raise typer.Exit(code=1)
        owned_ids.setdefault(param, {})[user] = value

    with ApiClient(cfg.base_url) as client:
        auth = AuthManager(cfg, client)
        findings = scan_ownership(endpoints, owned_ids, auth, client)

        if allow_unsafe_methods:
            typer.echo(
                "[WARNING] --allow-unsafe-methods is on: BFLA checks will send real "
                "DELETE/POST/PUT requests and may modify or delete data on the target.\n"
            )
        findings += scan_bfla(
            endpoints,
            ordinary_users=auth.users,
            auth=auth,
            client=client,
            allow_unsafe_methods=allow_unsafe_methods,
        )

    typer.echo(
        f"Scanned {len(endpoints)} endpoints, tested {sum(len(v) for v in owned_ids.values())} known resource(s)\n"
    )
    if not findings:
        typer.echo("No issues found.")
        return
    for f in findings:
        typer.echo(f"[{f.severity.value.upper()}] {f.title}  ({f.endpoint})")
        typer.echo(f"  {f.description}")
        typer.echo(f"  Remediation: {f.remediation}\n")


@app.command("check-schema")
def check_schema(
    path: str = typer.Argument(..., help="Unauthenticated POST/PUT endpoint, e.g. /identity/api/auth/signup"),
    name: str = typer.Option("Schema Test", help="Value for a 'name' field, if the endpoint needs one"),
    email: str = typer.Option(..., help="Base email; a unique variant is used for each request"),
    number: str = typer.Option("0100000000", help="Base phone number; a unique variant is used for each request"),
    password: str = typer.Option("Test@12345", help="Value for a 'password' field, if the endpoint needs one"),
    config: str = typer.Option("config.yaml", help="Path to config file"),
):
    """Check whether an unauthenticated POST/PUT endpoint rejects unknown extra fields (weak schema validation)."""
    cfg = load_config(config)
    endpoint = Endpoint(method="POST", path=path, requires_auth=False)
    base_body = {"name": name, "email": email, "number": number, "password": password}
    plugin = MassAssignmentPlugin(base_body, unique_fields=["email", "number"])
    with ApiClient(cfg.base_url) as client:
        auth = AuthManager(cfg, client)
        findings = plugin.run(endpoint, client, auth)
    if not findings:
        typer.echo(f"[OK] {path} rejected or did not accept extra fields the same way (or baseline request failed).")
        return
    for f in findings:
        typer.echo(f"[{f.severity.value.upper()}] {f.title}")
        typer.echo(f"  {f.description}")
        typer.echo(f"  Remediation: {f.remediation}")


@app.command("check-jwt")
def check_jwt(
    probe_path: str = typer.Argument(..., help="Authenticated GET endpoint, e.g. /identity/api/v2/user/dashboard"),
    user: str = typer.Option(..., help="Configured user (from config.yaml) to reuse a real token's payload from"),
    config: str = typer.Option("config.yaml", help="Path to config file"),
):
    """Check whether a protected endpoint accepts a JWT forged with alg:none (no signature)."""
    cfg = load_config(config)
    endpoint = Endpoint(method="GET", path=probe_path, requires_auth=True)
    plugin = JwtNonePlugin(probe_user=user, probe_path=probe_path)
    with ApiClient(cfg.base_url) as client:
        auth = AuthManager(cfg, client)
        findings = plugin.run(endpoint, client, auth)
    if not findings:
        typer.echo(f"[OK] {probe_path} rejected the forged alg:none token (or has no auth at all).")
        return
    for f in findings:
        typer.echo(f"[{f.severity.value.upper()}] {f.title}")
        typer.echo(f"  {f.description}")
        typer.echo(f"  Remediation: {f.remediation}")


@app.command("check-rate-limit")
def check_rate_limit(
    user: str = typer.Option(..., help="Configured user (from config.yaml) to probe failed logins against"),
    attempts: int = typer.Option(10, help="Number of consecutive failed login attempts to send"),
    config: str = typer.Option("config.yaml", help="Path to config file"),
):
    """Check whether repeated failed logins for one account are ever throttled or locked out."""
    cfg = load_config(config)
    endpoint = Endpoint(method="POST", path=cfg.login.path, requires_auth=False)
    plugin = RateLimitPlugin(target_user=user, attempts=attempts)
    with ApiClient(cfg.base_url) as client:
        auth = AuthManager(cfg, client)
        findings = plugin.run(endpoint, client, auth)
    if not findings:
        typer.echo(f"[OK] Rate limiting appears to be in place for '{user}' (or the account could not be re-verified).")
        return
    for f in findings:
        typer.echo(f"[{f.severity.value.upper()}] {f.title}")
        typer.echo(f"  {f.description}")
        typer.echo(f"  Remediation: {f.remediation}")


@app.command()
def report(
    file: str = typer.Argument(..., help="Postman Collection or OpenAPI file"),
    out: str = typer.Option("report.html", help="Output HTML file path"),
    ids: list[str] = typer.Option(
        [], "--id", help="Known resource id as param_name:user:id (repeatable), for BOLA/Missing-Auth checks"
    ),
    allow_unsafe_methods: bool = typer.Option(
        False, "--allow-unsafe-methods", help="For BFLA, use the endpoint's real method instead of a safe GET probe."
    ),
    jwt_probe_path: str = typer.Option(None, help="Authenticated GET endpoint to test for JWT alg:none"),
    jwt_probe_user: str = typer.Option(None, help="Configured user whose token to reuse for the JWT check"),
    rate_limit_user: str = typer.Option(None, help="Configured user to probe for missing login rate limiting"),
    schema_path: str = typer.Option(None, help="Unauthenticated POST endpoint to test for weak schema validation"),
    schema_email: str = typer.Option(None, help="Base email for the schema-validation check"),
    schema_number: str = typer.Option("0100000000", help="Base phone number for the schema-validation check"),
    config: str = typer.Option("config.yaml", help="Path to config file"),
):
    """Run every configured check against a target and write one HTML report."""
    cfg = load_config(config)
    endpoints = load_endpoints(file)

    owned_ids: dict[str, dict[str, str]] = {}
    for item in ids:
        param, user, value = item.split(":", 2)
        owned_ids.setdefault(param, {})[user] = value

    all_findings = []
    skipped = []

    with ApiClient(cfg.base_url) as client:
        auth = AuthManager(cfg, client)

        all_findings += scan_ownership(endpoints, owned_ids, auth, client)

        if allow_unsafe_methods:
            typer.echo("[WARNING] --allow-unsafe-methods is on: BFLA checks may modify or delete real data.\n")
        all_findings += scan_bfla(endpoints, ordinary_users=auth.users, auth=auth, client=client, allow_unsafe_methods=allow_unsafe_methods)

        if jwt_probe_path and jwt_probe_user:
            ep = Endpoint(method="GET", path=jwt_probe_path, requires_auth=True)
            all_findings += JwtNonePlugin(probe_user=jwt_probe_user, probe_path=jwt_probe_path).run(ep, client, auth)
        else:
            skipped.append("JWT alg:none (pass --jwt-probe-path and --jwt-probe-user)")

        if rate_limit_user:
            ep = Endpoint(method="POST", path=cfg.login.path, requires_auth=False)
            all_findings += RateLimitPlugin(target_user=rate_limit_user).run(ep, client, auth)
        else:
            skipped.append("Rate limiting (pass --rate-limit-user)")

        if schema_path and schema_email:
            ep = Endpoint(method="POST", path=schema_path, requires_auth=False)
            base_body = {"name": "Schema Test", "email": schema_email, "number": schema_number, "password": "Test@12345"}
            all_findings += MassAssignmentPlugin(base_body, unique_fields=["email", "number"]).run(ep, client, auth)
        else:
            skipped.append("Weak schema validation (pass --schema-path and --schema-email)")

    html = render_report(all_findings, target=cfg.base_url)
    with open(out, "w", encoding="utf-8") as f:
        f.write(html)

    typer.echo(f"Scanned {len(endpoints)} endpoints. {len(all_findings)} finding(s) written to {out}")
    if skipped:
        typer.echo("\nSkipped checks (missing options):")
        for s in skipped:
            typer.echo(f"  - {s}")


@app.command()
def version() -> None:
    typer.echo(__version__)
