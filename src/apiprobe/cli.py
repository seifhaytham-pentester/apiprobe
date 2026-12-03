import typer

from apiprobe import __version__
from apiprobe.auth import AuthError, AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import load_config
from apiprobe.models import Endpoint
from apiprobe.parsers import load_endpoints
from apiprobe.plugins.broken_auth import BrokenAuthPlugin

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
def version() -> None:
    typer.echo(__version__)
