"""Command-line interface: ``osintdeck modules | run | scan | extract | serve``."""

from __future__ import annotations

import asyncio
import getpass
import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from osintdeck import __version__
from osintdeck.config import get_settings
from osintdeck.core.defang import defang as defang_value
from osintdeck.core.defang import refang as refang_value
from osintdeck.core.http import build_client
from osintdeck.core.models import ModuleResult, Severity
from osintdeck.core.registry import registry
from osintdeck.core.report import summarize, to_json, to_markdown
from osintdeck.core.runner import Runner
from osintdeck.core.validators import detect_type

app = typer.Typer(
    name="osintdeck",
    help="Modular OSINT toolkit for defenders.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

SEVERITY_STYLE = {
    Severity.INFO: "cyan",
    Severity.LOW: "green",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "dark_orange",
    Severity.CRITICAL: "bold red",
}


def _version(value: bool) -> None:
    if value:
        console.print(f"osintdeck {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    """OSINTdeck — one deck, many OSINT tools."""


async def _execute(names: list[str] | None, target: str) -> list[ModuleResult]:
    settings = get_settings()
    async with build_client(settings) as client:
        runner = Runner(settings, client)
        return await runner.scan(target, names)


def _render(results: list[ModuleResult]) -> None:
    for result in results:
        colour = {"ok": "green", "error": "red", "skipped": "grey50"}[result.status]
        header = (
            f"[bold]{result.module}[/] [{colour}]{result.status}[/] [dim]{result.duration_ms} ms"
        )
        header += " (cached)" if result.cached else ""
        console.rule(header + "[/]", align="left")
        if result.error:
            console.print(f"  [{colour}]{result.error}[/]")
            continue
        table = Table(show_header=False, box=None, padding=(0, 1))
        for f in result.findings:
            style = SEVERITY_STYLE[f.severity]
            table.add_row(f"[{style}]{f.severity.upper():8}[/]", f.title, f"[dim]{f.detail}[/]")
        console.print(table)
    s = summarize(results)
    console.rule()
    console.print(
        f"[bold]Risk {s['risk_level'].upper()}[/] ({s['risk_score']}/100) · "
        + " · ".join(f"{k}: {v}" for k, v in s["findings"].items() if v)
    )


def _emit(target: str, results: list[ModuleResult], fmt: str, output: Path | None) -> None:
    if fmt == "table" and output is None:
        _render(results)
        return
    text = to_markdown(target, results) if fmt == "md" else to_json(target, results)
    if output:
        output.write_text(text, encoding="utf-8")
        console.print(f"[green]Report written to {output}[/]")
    else:
        typer.echo(text)


FormatOpt = Annotated[str, typer.Option("--format", "-f", help="table, json or md")]
OutputOpt = Annotated[Path | None, typer.Option("--output", "-o", help="Write report to file")]


@app.command("modules")
def list_modules(as_json: Annotated[bool, typer.Option("--json")] = False) -> None:
    """List every available OSINT module."""
    settings = get_settings()
    infos = [m.info(settings) for m in registry.all()]
    if as_json:
        typer.echo(json.dumps([i.model_dump(mode="json") for i in infos], indent=2))
        return
    table = Table(title="OSINTdeck modules")
    for col in ("Name", "Category", "Inputs", "Status", "Description"):
        table.add_column(col)
    for i in infos:
        status = "[green]ready[/]" if i.available else f"[grey50]needs {i.requires_key}[/]"
        table.add_row(i.name, i.category, ", ".join(i.input_types), status, i.description)
    console.print(table)


@app.command()
def run(
    module: Annotated[str, typer.Argument(help="Module name, see `osintdeck modules`")],
    target: Annotated[str, typer.Argument(help="Target (domain, IP, URL, hash, file path…)")],
    fmt: FormatOpt = "table",
    output: OutputOpt = None,
) -> None:
    """Run a single module against a target."""
    results = asyncio.run(_execute([module], target))
    _emit(target, results, fmt, output)
    if results[0].status == "error":
        raise typer.Exit(code=1)


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="Target to investigate")],
    modules: Annotated[
        str | None, typer.Option("--modules", "-m", help="Comma-separated module names")
    ] = None,
    fmt: FormatOpt = "table",
    output: OutputOpt = None,
) -> None:
    """Run every module that fits the target type (or a chosen subset)."""
    names = [m.strip() for m in modules.split(",")] if modules else None
    if not names:
        console.print(f"[dim]Detected target type: {detect_type(target)}[/]")
    results = asyncio.run(_execute(names, target))
    _emit(target, results, fmt, output)


@app.command()
def extract(
    source: Annotated[Path, typer.Argument(help="Text file to extract IOCs from ('-' = stdin)")],
    fmt: FormatOpt = "table",
    output: OutputOpt = None,
) -> None:
    """Extract indicators of compromise from a report, email or log file."""
    text = typer.get_text_stream("stdin").read() if str(source) == "-" else source.read_text()
    results = asyncio.run(_execute(["ioc-extract"], text))
    if fmt == "table" and output is None:
        for kind, values in results[0].data.get("iocs", {}).items():
            console.print(f"[bold cyan]{kind}[/] ({len(values)})")
            for v in values:
                console.print(f"  {v}")
        return
    _emit(str(source), results, fmt, output)


@app.command()
def password() -> None:
    """Check a password against breach corpora (prompted, never echoed)."""
    secret = getpass.getpass("Password: ")
    _render(asyncio.run(_execute(["pwned-password"], secret)))


@app.command()
def defang(value: str) -> None:
    """Defang an indicator so it is safe to share."""
    typer.echo(defang_value(value))


@app.command()
def refang(value: str) -> None:
    """Restore a defanged indicator."""
    typer.echo(refang_value(value))


@app.command()
def serve(
    host: Annotated[str, typer.Option(help="Bind address")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port")] = 8000,
    reload: Annotated[bool, typer.Option(help="Auto-reload (development)")] = False,
) -> None:
    """Start the web portal."""
    import uvicorn

    uvicorn.run("osintdeck.web.app:create_app", factory=True, host=host, port=port, reload=reload)
