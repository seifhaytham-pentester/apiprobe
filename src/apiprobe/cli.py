import typer

from apiprobe import __version__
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


@app.command()
def version() -> None:
    typer.echo(__version__)
