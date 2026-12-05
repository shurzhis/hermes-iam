import json
import time
from pathlib import Path
from typing import Optional
import httpx
import typer
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

app = typer.Typer(name="hermes", help="Hermes-IAM CLI", no_args_is_help=True)
console = Console()
BASE_URL = "http://localhost:8000/api/iam"


def _req(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    try:
        with httpx.Client(timeout=30.0) as client:
            r = client.get(f"{BASE_URL}{path}") if method == "GET" else client.post(f"{BASE_URL}{path}", json=payload or {})
            return r.status_code, r.json()
    except httpx.ConnectError:
        console.print(Panel("[bold red]Backend offline.[/bold red] Arranca: [cyan]uv run uvicorn core.asgi:application --reload --port 8000[/cyan]", border_style="red"))
        raise typer.Exit(1)


def _show_findings(title: str, findings: list[dict]) -> None:
    if not findings:
        console.print(Panel("[bold green]0 hallazgos. Postura limpia.[/bold green]", title=title, border_style="green"))
        return
    t = Table(title=title, show_lines=True, header_style="bold cyan")
    t.add_column("Severidad", width=10)
    t.add_column("Regla / Vector", style="bold")
    t.add_column("Recurso")
    t.add_column("Detalle")
    for f in findings:
        sev = str(f.get("severity", "INFO")).upper()
        c = "red" if sev in ("CRITICAL", "ERROR") else "yellow" if sev == "HIGH" else "blue"
        t.add_row(f"[bold {c}]{sev}[/bold {c}]", str(f.get("issue") or f.get("rule") or "FINDING"), str(f.get("resource") or f.get("platform") or "N/A"), str(f.get("detail") or f.get("message") or ""))
    console.print(t)


@app.command()
def login(username: str, password: str, ip: Optional[str] = typer.Option(None, "--ip"), ua: Optional[str] = typer.Option(None, "--ua")):
    status, data = _req("POST", "/login", {"username": username, "password": password, "simulated_ip": ip, "simulated_ua": ua})
    color = "green" if status == 200 else "red"
    console.print(Panel(json.dumps(data, indent=2, ensure_ascii=False), title=f"Login HTTP {status}", border_style=color))


@app.command("audit-code")
def audit_code(target: Optional[str] = typer.Argument(None)):
    snippet = Path(target).read_text(encoding="utf-8", errors="ignore") if target and Path(target).is_file() else target
    with console.status("[cyan]Auditando código/JWT/URL...[/cyan]"):
        _, data = _req("POST", "/audit-code", {"code_snippet": snippet})
    _show_findings(f"AppSec ({data.get('total_issues', 0)} hallazgos)", data.get("findings", []))
    if data.get("remediation"):
        console.print(Panel(Syntax(data["remediation"], "python", theme="monokai", word_wrap=True), title="Parche IA", border_style="cyan"))


@app.command("audit-cloud")
def audit_cloud(provider: str = typer.Option("ALL", "--provider", "-p")):
    with console.status(f"[cyan]Auditando Cloud ({provider.upper()})...[/cyan]"):
        _, data = _req("POST", "/audit-cloud", {"provider": provider.upper(), "policy_json": None})
    _show_findings(f"Cloud IAM — {data.get('provider', provider)}", data.get("findings", []))
    if data.get("remediation"):
        console.print(Panel(data["remediation"], title="Remediación IAM", border_style="yellow"))


@app.command("audit-linux")
def audit_linux():
    with console.status("[cyan]Auditando host Linux...[/cyan]"):
        _, data = _req("POST", "/audit-linux", {})
    _show_findings("Linux Host IAM", data.get("findings", []))


@app.command()
def honeypot():
    status, data = _req("GET", "/honeypot/admin-keys")
    console.print(Panel(json.dumps(data, indent=2, ensure_ascii=False), title=f"Honeypot HTTP {status}", border_style="red"))


@app.command()
def radar(watch: bool = typer.Option(False, "--watch", "-w")):
    def render() -> Table:
        _, data = _req("GET", "/telemetry")
        t = Table(title="HERMES RADAR EN VIVO", show_lines=True, header_style="bold magenta")
        for col in ("ID", "Hora", "Severidad", "Ataque", "IP", "Alerta", "Diagnóstico"):
            t.add_column(col)
        for i in data.get("incidents", [])[:15]:
            t.add_row(str(i.get("id")), str(i.get("timestamp", ""))[:19], str(i.get("severity")), str(i.get("attack_type")), str(i.get("source_ip")), str(i.get("alert_dispatched")), str(i.get("ai_diagnosis", ""))[:90])
        return t

    if not watch:
        console.print(render())
        return
    with Live(render(), refresh_per_second=1, console=console) as live:
        while True:
            time.sleep(3)
            live.update(render())


if __name__ == "__main__":
    app()
