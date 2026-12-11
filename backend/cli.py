#!/usr/bin/env python3
"""
OSINT-RCE-Enterprise CLI
Command-line interface for scanning URLs, IP addresses, and domains.
"""

import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

import click
import httpx
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel
from rich.syntax import Syntax

console = Console()


class OSINTClient:
    """Client for interacting with OSINT-RCE API."""

    def __init__(self, base_url: str, token: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.client = httpx.AsyncClient(timeout=120.0)

    async def close(self):
        await self.client.aclose()

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def login(self, email: str, password: str) -> Dict[str, Any]:
        response = await self.client.post(
            f"{self.base_url}/api/v1/auth/login",
            data={"username": email, "password": password},
        )
        response.raise_for_status()
        data = response.json()
        self.token = data["access_token"]
        return data

    async def scan_target(
        self,
        target: str,
        scan_types: List[str],
        ports: Optional[List[int]] = None,
    ) -> Dict[str, Any]:
        """Direct scan a target (URL, IP, or domain) without creating an asset."""
        response = await self.client.post(
            f"{self.base_url}/api/v1/osint/scan",
            headers=self._headers(),
            json={
                "target": target,
                "scan_types": scan_types,
                "ports": ports,
            },
        )
        response.raise_for_status()
        return response.json()

    async def get_scan_results(self, scan_id: str) -> Dict[str, Any]:
        response = await self.client.get(
            f"{self.base_url}/api/v1/osint/scans/{scan_id}",
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    async def get_subdomains(self, domain: str) -> List[Dict[str, Any]]:
        response = await self.client.get(
            f"{self.base_url}/api/v1/osint/subdomains/{domain}",
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    async def get_port_scan(self, target: str, ports: Optional[List[int]] = None) -> List[Dict[str, Any]]:
        params = {}
        if ports:
            params["ports"] = ",".join(map(str, ports))
        response = await self.client.get(
            f"{self.base_url}/api/v1/osint/ports/{target}",
            headers=self._headers(),
            params=params,
        )
        response.raise_for_status()
        return response.json()

    async def get_ssl_info(self, domain: str) -> Dict[str, Any]:
        response = await self.client.get(
            f"{self.base_url}/api/v1/osint/ssl/{domain}",
            headers=self._headers(),
        )
        response.raise_for_status()
        return response.json()

    async def query_threat_intel(
        self, query: str, sources: Optional[List[str]] = None, limit: int = 100
    ) -> Dict[str, Any]:
        response = await self.client.post(
            f"{self.base_url}/api/v1/osint/query",
            headers=self._headers(),
            json={"query": query, "sources": sources, "limit": limit},
        )
        response.raise_for_status()
        return response.json()

    async def create_asset(
        self,
        name: str,
        asset_type: str,
        value: str,
        description: str = "",
        criticality: str = "medium",
    ) -> Dict[str, Any]:
        response = await self.client.post(
            f"{self.base_url}/api/v1/assets",
            headers=self._headers(),
            json={
                "name": name,
                "type": asset_type,
                "value": value,
                "description": description,
                "criticality": criticality,
            },
        )
        response.raise_for_status()
        return response.json()

    async def list_assets(self, page: int = 1, page_size: int = 20) -> Dict[str, Any]:
        response = await self.client.get(
            f"{self.base_url}/api/v1/assets",
            headers=self._headers(),
            params={"page": page, "page_size": page_size},
        )
        response.raise_for_status()
        return response.json()

    async def trigger_asset_scan(
        self, asset_id: str, scan_types: List[str]
    ) -> Dict[str, Any]:
        response = await self.client.post(
            f"{self.base_url}/api/v1/assets/{asset_id}/scan",
            headers=self._headers(),
            json={"scan_types": scan_types},
        )
        response.raise_for_status()
        return response.json()


def validate_target(ctx, param, value):
    """Validate target is a URL, IP, or domain."""
    if not value:
        raise click.BadParameter("Target is required")
    return value


def parse_scan_types(ctx, param, value):
    """Parse comma-separated scan types."""
    if not value:
        return [
            "subdomain_enumeration",
            "port_scan",
            "service_detection",
            "ssl_certificate",
            "dns_records",
            "whois",
            "technology_detection",
        ]
    return [s.strip() for s in value.split(",")]


def parse_ports(ctx, param, value):
    """Parse ports from string (e.g., '80,443,8080-8090')."""
    if not value:
        return None
    ports = []
    for part in value.split(","):
        part = part.strip()
        if "-" in part:
            start, end = map(int, part.split("-"))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return ports


@click.group()
@click.option("--url", "-u", default="http://localhost:8000", help="API base URL")
@click.option("--token", "-t", envvar="OSINT_TOKEN", help="Authentication token")
@click.option("--email", "-e", help="Email for login")
@click.option("--password", "-p", help="Password for login")
@click.pass_context
def cli(ctx, url, token, email, password):
    """OSINT-RCE-Enterprise CLI - Security scanning for URLs, IPs, and domains."""
    ctx.ensure_object(dict)
    ctx.obj["client"] = OSINTClient(url, token)
    ctx.obj["email"] = email
    ctx.obj["password"] = password


@cli.command()
@click.argument("target", callback=validate_target)
@click.option(
    "--scan-types",
    "-s",
    default=None,
    callback=parse_scan_types,
    help="Comma-separated scan types (default: all)",
)
@click.option(
    "--ports",
    callback=parse_ports,
    help="Ports to scan (e.g., '80,443,8080-8090')",
)
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
@click.option("--wait/--no-wait", default=True, help="Wait for scan completion")
@click.pass_context
def scan(ctx, target, scan_types, ports, output, wait):
    """Scan a target (URL, IP address, or domain)."""
    client = ctx.obj["client"]
    email = ctx.obj["email"]
    password = ctx.obj["password"]

    async def _scan():
        if email and password and not client.token:
            console.print("[yellow]Logging in...[/yellow]")
            await client.login(email, password)

        console.print(f"[green]Starting scan for: {target}[/green]")
        console.print(f"[cyan]Scan types: {', '.join(scan_types)}[/cyan]")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Scanning...", total=None)

            result = await client.scan_target(target, scan_types, ports)
            scan_id = result.get("scan_id")

            if wait and scan_id:
                progress.update(task, description="Waiting for completion...")
                while True:
                    scan_result = await client.get_scan_results(scan_id)
                    if scan_result.get("status") in ["completed", "failed"]:
                        result = scan_result
                        break
                    await asyncio.sleep(2)

        console.print("[green]Scan completed![/green]")

        if output:
            with open(output, "w") as f:
                json.dump(result, f, indent=2, default=str)
            console.print(f"[green]Results saved to {output}[/green]")
        else:
            _display_results(result)

    asyncio.run(_scan())


@cli.command()
@click.argument("domain", callback=validate_target)
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
@click.pass_context
def subdomains(ctx, domain, output):
    """Enumerate subdomains for a domain."""
    client = ctx.obj["client"]
    email = ctx.obj["email"]
    password = ctx.obj["password"]

    async def _subdomains():
        if email and password and not client.token:
            await client.login(email, password)

        console.print(f"[green]Enumerating subdomains for: {domain}[/green]")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            progress.add_task("Enumerating...", total=None)
            results = await client.get_subdomains(domain)

        _display_subdomains(results)

        if output:
            with open(output, "w") as f:
                json.dump(results, f, indent=2, default=str)
            console.print(f"[green]Results saved to {output}[/green]")

    asyncio.run(_subdomains())


@cli.command()
@click.argument("target", callback=validate_target)
@click.option(
    "--ports",
    callback=parse_ports,
    help="Ports to scan (e.g., '80,443,8080-8090')",
)
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
@click.pass_context
def ports(ctx, target, ports, output):
    """Scan ports on a target."""
    client = ctx.obj["client"]
    email = ctx.obj["email"]
    password = ctx.obj["password"]

    async def _ports():
        if email and password and not client.token:
            await client.login(email, password)

        console.print(f"[green]Scanning ports on: {target}[/green]")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            progress.add_task("Scanning...", total=None)
            results = await client.get_port_scan(target, ports)

        _display_ports(results)

        if output:
            with open(output, "w") as f:
                json.dump(results, f, indent=2, default=str)
            console.print(f"[green]Results saved to {output}[/green]")

    asyncio.run(_ports())


@cli.command()
@click.argument("domain", callback=validate_target)
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
@click.pass_context
def ssl(ctx, domain, output):
    """Get SSL certificate information for a domain."""
    client = ctx.obj["client"]
    email = ctx.obj["email"]
    password = ctx.obj["password"]

    async def _ssl():
        if email and password and not client.token:
            await client.login(email, password)

        console.print(f"[green]Getting SSL certificate for: {domain}[/green]")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            progress.add_task("Fetching...", total=None)
            result = await client.get_ssl_info(domain)

        _display_ssl(result)

        if output:
            with open(output, "w") as f:
                json.dump(result, f, indent=2, default=str)
            console.print(f"[green]Results saved to {output}[/green]")

    asyncio.run(_ssl())


@cli.command()
@click.argument("query")
@click.option(
    "--sources",
    "-s",
    default=None,
    help="Comma-separated sources (shodan, virustotal, censys, nvd)",
)
@click.option("--limit", "-l", default=100, help="Maximum results")
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
@click.pass_context
def intel(ctx, query, sources, limit, output):
    """Query threat intelligence for an indicator."""
    client = ctx.obj["client"]
    email = ctx.obj["email"]
    password = ctx.obj["password"]

    async def _intel():
        if email and password and not client.token:
            await client.login(email, password)

        source_list = sources.split(",") if sources else None
        console.print(f"[green]Querying threat intelligence for: {query}[/green]")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            progress.add_task("Querying...", total=None)
            result = await client.query_threat_intel(query, source_list, limit)

        _display_threat_intel(result)

        if output:
            with open(output, "w") as f:
                json.dump(result, f, indent=2, default=str)
            console.print(f"[green]Results saved to {output}[/green]")

    asyncio.run(_intel())


@cli.command()
@click.option("--name", "-n", required=True, help="Asset name")
@click.option(
    "--type",
    "-t",
    required=True,
    type=click.Choice(["domain", "subdomain", "ip_address", "cidr", "url", "service"]),
    help="Asset type",
)
@click.option("--value", "-v", required=True, help="Asset value (domain, IP, URL)")
@click.option("--description", "-d", default="", help="Asset description")
@click.option(
    "--criticality",
    "-c",
    default="medium",
    type=click.Choice(["critical", "high", "medium", "low", "info"]),
    help="Asset criticality",
)
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
@click.pass_context
def add_asset(ctx, name, type, value, description, criticality, output):
    """Register a new asset for monitoring."""
    client = ctx.obj["client"]
    email = ctx.obj["email"]
    password = ctx.obj["password"]

    async def _add_asset():
        if email and password and not client.token:
            await client.login(email, password)

        console.print(f"[green]Creating asset: {name}[/green]")
        result = await client.create_asset(name, type, value, description, criticality)

        console.print("[green]Asset created![/green]")
        console.print(f"[cyan]ID: {result['id']}[/cyan]")

        if output:
            with open(output, "w") as f:
                json.dump(result, f, indent=2, default=str)
            console.print(f"[green]Results saved to {output}[/green]")

    asyncio.run(_add_asset())


@cli.command()
@click.option("--page", default=1, help="Page number")
@click.option("--page-size", default=20, help="Page size")
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
@click.pass_context
def list_assets(ctx, page, page_size, output):
    """List registered assets."""
    client = ctx.obj["client"]
    email = ctx.obj["email"]
    password = ctx.obj["password"]

    async def _list_assets():
        if email and password and not client.token:
            await client.login(email, password)

        console.print("[green]Fetching assets...[/green]")
        result = await client.list_assets(page, page_size)

        _display_assets(result["assets"])

        if output:
            with open(output, "w") as f:
                json.dump(result, f, indent=2, default=str)
            console.print(f"[green]Results saved to {output}[/green]")

    asyncio.run(_list_assets())


@cli.command()
@click.argument("asset_id")
@click.option(
    "--scan-types",
    "-s",
    default=None,
    callback=parse_scan_types,
    help="Comma-separated scan types",
)
@click.option("--output", "-o", type=click.Path(), help="Output file (JSON)")
@click.pass_context
def scan_asset(ctx, asset_id, scan_types, output):
    """Trigger a scan on a registered asset."""
    client = ctx.obj["client"]
    email = ctx.obj["email"]
    password = ctx.obj["password"]

    async def _scan_asset():
        if email and password and not client.token:
            await client.login(email, password)

        console.print(f"[green]Triggering scan for asset: {asset_id}[/green]")
        result = await client.trigger_asset_scan(asset_id, scan_types)

        console.print("[green]Scan triggered![/green]")
        console.print(f"[cyan]Scan ID: {result['scan_id']}[/cyan]")

        if output:
            with open(output, "w") as f:
                json.dump(result, f, indent=2, default=str)
            console.print(f"[green]Results saved to {output}[/green]")

    asyncio.run(_scan_asset())


@cli.command()
@click.pass_context
def version(ctx):
    """Show version information."""
    console.print(Panel.fit(
        "[bold blue]OSINT-RCE-Enterprise CLI[/bold blue]\n"
        "Version: 1.0.0\n"
        "Enterprise OSINT Platform with Risk & Compliance Engine",
        title="Version"
    ))


def _display_results(result: Dict[str, Any]):
    """Display scan results in a formatted way."""
    console.print("\n[bold]Scan Results[/bold]")
    console.print(f"Status: [green]{result.get('status', 'unknown')}[/green]")
    console.print(f"Scan ID: [cyan]{result.get('scan_id', 'N/A')}[/cyan]")

    results = result.get("results", {})
    if results:
        console.print("\n[bold]Findings:[/bold]")

        if "subdomains" in results:
            console.print(f"\n[cyan]Subdomains found: {len(results['subdomains'])}[/cyan]")
            _display_subdomains(results["subdomains"][:10])

        if "ports" in results:
            console.print(f"\n[cyan]Open ports found: {len(results['ports'])}[/cyan]")
            _display_ports(results["ports"])

        if "ssl" in results:
            console.print(f"\n[cyan]SSL certificates: {len(results['ssl'])}[/cyan]")
            for ssl_info in results["ssl"][:5]:
                _display_ssl(ssl_info)

        if "technologies" in results:
            console.print(f"\n[cyan]Technologies detected: {len(results['technologies'])}[/cyan]")
            _display_technologies(results["technologies"])

        if "errors" in results:
            console.print(f"\n[red]Errors: {len(results['errors'])}[/red]")
            for err in results["errors"]:
                console.print(f"  [red]{err['type']}: {err['error']}[/red]")


def _display_subdomains(subdomains: List[Dict[str, Any]]):
    """Display subdomains in a table."""
    if not subdomains:
        console.print("  No subdomains found")
        return

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Subdomain", style="cyan")
    table.add_column("IP Addresses", style="green")
    table.add_column("Source", style="yellow")
    table.add_column("Status", style="blue")

    for sub in subdomains:
        ips = ", ".join(sub.get("ip_addresses", [])) or "N/A"
        table.add_row(
            sub.get("subdomain", "N/A"),
            ips,
            sub.get("source", "N/A"),
            str(sub.get("status_code", "N/A")),
        )

    console.print(table)


def _display_ports(ports: List[Dict[str, Any]]):
    """Display port scan results in a table."""
    if not ports:
        console.print("  No open ports found")
        return

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("IP", style="cyan")
    table.add_column("Port", style="green")
    table.add_column("Protocol", style="yellow")
    table.add_column("State", style="blue")
    table.add_column("Service", style="magenta")
    table.add_column("Version", style="dim")

    for port in ports:
        table.add_row(
            port.get("ip", "N/A"),
            str(port.get("port", "N/A")),
            port.get("protocol", "N/A"),
            port.get("state", "N/A"),
            port.get("service", "N/A"),
            port.get("version", "N/A"),
        )

    console.print(table)


def _display_ssl(ssl_info: Dict[str, Any]):
    """Display SSL certificate information."""
    if "error" in ssl_info:
        console.print(f"  [red]Error: {ssl_info['error']}[/red]")
        return

    console.print(f"  [cyan]Domain:[/cyan] {ssl_info.get('domain', 'N/A')}")
    console.print(f"  [cyan]Issuer:[/cyan] {ssl_info.get('issuer', 'N/A')}")
    console.print(f"  [cyan]Subject:[/cyan] {ssl_info.get('subject', 'N/A')}")
    console.print(f"  [cyan]Valid From:[/cyan] {ssl_info.get('valid_from', 'N/A')}")
    console.print(f"  [cyan]Valid To:[/cyan] {ssl_info.get('valid_to', 'N/A')}")
    console.print(f"  [cyan]SAN:[/cyan] {', '.join(ssl_info.get('san', [])) or 'None'}")
    console.print(f"  [cyan]TLS Version:[/cyan] {ssl_info.get('tls_version', 'N/A')}")


def _display_technologies(technologies: List[Dict[str, Any]]):
    """Display detected technologies."""
    if not technologies:
        console.print("  No technologies detected")
        return

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Name", style="cyan")
    table.add_column("Version", style="green")
    table.add_column("Categories", style="yellow")
    table.add_column("Confidence", style="blue")

    for tech in technologies:
        table.add_row(
            tech.get("name", "N/A"),
            tech.get("version", "N/A"),
            ", ".join(tech.get("categories", [])),
            f"{tech.get('confidence', 0)}%",
        )

    console.print(table)


def _display_threat_intel(result: Dict[str, Any]):
    """Display threat intelligence results."""
    console.print(f"\n[bold]Threat Intelligence Results[/bold]")
    console.print(f"Query: [cyan]{result.get('query', 'N/A')}[/cyan]")
    console.print(f"Total results: [green]{result.get('total', 0)}[/green]")
    console.print(f"Sources queried: [yellow]{', '.join(result.get('sources_queried', []))}[/yellow]")
    console.print(f"Query time: [blue]{result.get('query_time_ms', 0)}ms[/blue]")

    results = result.get("results", [])
    if results:
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Indicator", style="cyan")
        table.add_column("Type", style="green")
        table.add_column("Source", style="yellow")
        table.add_column("Confidence", style="blue")
        table.add_column("Description", style="dim", max_width=50)

        for r in results[:20]:
            table.add_row(
                r.get("indicator", "N/A"),
                r.get("type", "N/A"),
                r.get("source", "N/A"),
                f"{r.get('confidence', 0)}%",
                r.get("description", "")[:50],
            )

        console.print(table)


def _display_assets(assets: List[Dict[str, Any]]):
    """Display assets in a table."""
    if not assets:
        console.print("No assets found")
        return

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("ID", style="dim", max_width=36)
    table.add_column("Name", style="cyan")
    table.add_column("Type", style="green")
    table.add_column("Value", style="yellow", max_width=40)
    table.add_column("Criticality", style="red")
    table.add_column("Status", style="blue")

    for asset in assets:
        crit_color = {
            "critical": "red",
            "high": "orange3",
            "medium": "yellow",
            "low": "green",
            "info": "blue",
        }.get(asset.get("criticality", ""), "white")

        table.add_row(
            asset.get("id", "N/A"),
            asset.get("name", "N/A"),
            asset.get("type", "N/A"),
            asset.get("value", "N/A"),
            f"[{crit_color}]{asset.get('criticality', 'N/A')}[/{crit_color}]",
            asset.get("status", "N/A"),
        )

    console.print(table)


if __name__ == "__main__":
    cli()