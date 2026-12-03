import typer

from apiprobe import __version__
from apiprobe.auth import AuthError, AuthManager
from apiprobe.client import ApiClient
from apiprobe.config import load_config
from apiprobe.parsers import load_endpoints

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
    """Log in as every configured user and report success (tokens are never printed in full)."""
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


@app.command()
def version() -> None:
    typer.echo(__version__)
