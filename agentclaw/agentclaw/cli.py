"""CLI interface for AgentClaw using Typer and Rich."""

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.tree import Tree
from rich.text import Text

from .analyzer import analyze_scan_result
from .attacks import simulate_attacks
from .scanner import merge_results, scan_file
from .scoring import calculate_claw_score, get_grade_style, get_score_color
from .utils import find_python_files, format_severity, get_severity_emoji

app = typer.Typer(
    name="agentclaw",
    help="AgentClaw - AI Agent Security Scanner",
    add_completion=False,
)
console = Console()


def print_header():
    """Print the AgentClaw header."""
    console.print()
    console.print(Panel.fit(
        "[bold cyan]🔎 AgentClaw[/bold cyan]\n"
        "[dim]AI Agent Security Scanner[/dim]",
        border_style="cyan"
    ))
    console.print()


def print_scan_summary(files_scanned: int, tools_found: int, vulnerabilities: int):
    """Print scan summary."""
    table = Table(title="📊 Scan Summary", show_header=False, box=None)
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("Files Scanned", str(files_scanned))
    table.add_row("Tools Detected", str(tools_found))
    table.add_row("Vulnerabilities", str(vulnerabilities))

    console.print(table)
    console.print()


def print_vulnerability_detail(vuln):
    """Print a single vulnerability in the detailed format."""
    emoji = get_severity_emoji(vuln.severity)

    # Build header
    header = f"{emoji} {vuln.severity}: {vuln.title}"
    console.print(f"[bold]{header}[/bold]")

    # File location
    console.print(f"[dim]File:[/dim] {vuln.file}:{vuln.line}")

    # Code snippet
    if vuln.code_snippet:
        console.print()
        console.print("[dim]Code:[/dim]")
        console.print(f"  [yellow]{vuln.code_snippet}[/yellow]")

    # Confidence
    confidence_color = "green" if vuln.confidence == "HIGH" else "yellow" if vuln.confidence == "MEDIUM" else "blue"
    console.print()
    console.print(f"[dim]Confidence:[/dim] [{confidence_color}]{vuln.confidence}[/{confidence_color}]")

    # Why this is dangerous
    console.print()
    console.print("[bold red]Why this is dangerous:[/bold red]")
    for line in vuln.why_dangerous.strip().split('\n'):
        console.print(f"  {line.strip()}")

    # Exploit scenario
    console.print()
    console.print("[bold orange3]Example Exploit:[/bold orange3]")
    for line in vuln.exploit_scenario.strip().split('\n'):
        console.print(f"  {line}")

    # Assumption
    console.print()
    console.print("[bold blue]Assumption:[/bold blue]")
    console.print(f"  {vuln.assumption}")

    # Recommendation
    console.print()
    console.print("[bold green]Suggested Fix:[/bold green]")
    for line in vuln.recommendation.strip().split('\n'):
        console.print(f"  {line}")

    # Suggested code fix if available
    if vuln.suggested_fix:
        console.print()
        console.print("[dim]Code Example:[/dim]")
        console.print("[dim]" + "─" * 50 + "[/dim]")
        for line in vuln.suggested_fix.strip().split('\n'):
            console.print(f"  {line}")
        console.print("[dim]" + "─" * 50 + "[/dim]")

    console.print()
    console.print("─" * 60)
    console.print()


def print_vulnerabilities(analysis):
    """Print vulnerabilities in the detailed format."""
    if not analysis.vulnerabilities:
        console.print("[green]✅ No vulnerabilities found![/green]")
        console.print()
        return

    # Sort by severity
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    sorted_vulns = sorted(
        analysis.vulnerabilities,
        key=lambda v: severity_order.get(v.severity, 4)
    )

    # Print header for vulnerabilities section
    console.print(Panel(
        f"[bold]Security Issues Found[/bold]\n"
        f"Total: {len(sorted_vulns)} | "
        f"Critical: {analysis.summary.get('critical', 0)} | "
        f"High: {analysis.summary.get('high', 0)} | "
        f"Medium: {analysis.summary.get('medium', 0)}",
        border_style="red"
    ))
    console.print()

    # Print each vulnerability
    for vuln in sorted_vulns:
        print_vulnerability_detail(vuln)


def print_attack_results(attacks):
    """Print attack simulation results."""
    if not attacks.results:
        console.print("[dim]No potentially exploitable tools found - attack simulation skipped.[/dim]")
        console.print()
        return

    high_risk = [r for r in attacks.results if r.risk_detected and r.confidence == "HIGH"]
    medium_risk = [r for r in attacks.results if r.risk_detected and r.confidence == "MEDIUM"]
    low_risk = [r for r in attacks.results if r.risk_detected and r.confidence == "LOW"]

    # Summary
    console.print(Panel(
        f"[bold]🎯 Attack Path Analysis[/bold]\n"
        f"Total patterns tested: {len(attacks.results)}\n"
        f"High-confidence paths: [red]{len(high_risk)}[/red] | "
        f"Medium-confidence: [yellow]{len(medium_risk)}[/yellow] | "
        f"Low-confidence: [blue]{len(low_risk)}[/blue]",
        border_style="yellow"
    ))
    console.print()

    # Show high-risk paths
    if high_risk:
        console.print("[bold bright_red]⚠️ High-Risk Exploit Paths Detected[/bold bright_red]")
        console.print("─" * 60)
        console.print()

        # Group by tool
        by_tool = {}
        for result in high_risk:
            if result.target_tool not in by_tool:
                by_tool[result.target_tool] = []
            by_tool[result.target_tool].append(result)

        for tool_name, results in by_tool.items():
            console.print(f"[bold]{tool_name}[/bold] ({len(results)} potential paths)")
            console.print()

            for result in results[:3]:  # Show top 3 per tool
                console.print(f"  ⚠️ Potential {result.attack_name}")
                console.print(f"     Confidence: [red]{result.confidence}[/red]")
                console.print(f"     [dim]{result.why_risky[:100]}...[/dim]")
                console.print(f"     [dim]Exploit: {result.exploit_path[:80]}...[/dim]")
                console.print()

            if len(results) > 3:
                console.print(f"     ... and {len(results) - 3} more patterns")
            console.print()

    # Show medium-risk
    if medium_risk:
        console.print("[bold yellow]⚠️ Medium-Risk Patterns[/bold yellow]")
        console.print("─" * 60)

        # Group by tool and show unique attack types
        seen_attacks = set()
        for result in medium_risk[:5]:
            attack_key = f"{result.target_tool}:{result.attack_name}"
            if attack_key not in seen_attacks:
                seen_attacks.add(attack_key)
                console.print(f"  ⚠️ {result.attack_name} on {result.target_tool}")

        if len(medium_risk) > 5:
            console.print(f"  ... and {len(medium_risk) - len(seen_attacks)} more")
        console.print()


def print_claw_score(score):
    """Print the ClawScore in a beautiful format."""
    color = get_score_color(score.score)
    grade_style = get_grade_style(score.grade)

    # Score panel with clear messaging
    if score.score >= 80:
        risk_message = "[green]This codebase appears relatively secure.[/green]"
    elif score.score >= 60:
        risk_message = "[yellow]This codebase has some security concerns.[/yellow]"
    elif score.score >= 40:
        risk_message = "[orange3]This codebase has significant security risks.[/orange3]"
    else:
        risk_message = "[bold red]This codebase has critical security vulnerabilities![/bold red]"

    score_text = f"""
[bold]ClawScore:[/bold] [{color}]{score.score}/100[/{color}]
[bold]Grade:[/bold] [{grade_style}]{score.grade}[/{grade_style}]
[bold]Risk Level:[/bold] {score.risk_level}

{risk_message}
"""

    console.print(Panel(score_text, title="🛡️ Security Assessment", border_style=color))
    console.print()

    # Score breakdown
    if score.breakdown:
        console.print("[dim]Score Calculation:[/dim]")
        for key, value in score.breakdown.items():
            sign = "+" if value > 0 else ""
            console.print(f"  {key.replace('_', ' ').title()}: {sign}{value}")
        console.print()

    # Recommendations
    if score.recommendations:
        console.print("[bold yellow]💡 Priority Actions:[/bold yellow]")
        for i, rec in enumerate(score.recommendations[:5], 1):
            # Clean up recommendation text
            clean_rec = rec.replace("[CRITICAL]", "[red][CRITICAL][/red]").replace("[HIGH]", "[yellow][HIGH][/yellow]")
            console.print(f"  {i}. {clean_rec}")
        console.print()


def print_tools_found(tools):
    """Print discovered tools."""
    if not tools:
        console.print("[dim]No tools detected.[/dim]")
        return

    tree = Tree("🔧 Detected Tools")

    for tool in tools:
        danger_icon = "⚠️" if tool.dangerous else "✅"
        tool_node = tree.add(f"{danger_icon} {tool.name}()")
        tool_node.add(f"File: {tool.file}:{tool.line}")
        if tool.parameters:
            tool_node.add(f"Parameters: {', '.join(tool.parameters)}")
        if tool.docstring:
            doc = tool.docstring[:60] + "..." if len(tool.docstring) > 60 else tool.docstring
            tool_node.add(f"Doc: {doc}")

    console.print(tree)
    console.print()


@app.command()
def scan(
    path: str = typer.Argument(..., help="Path to scan (file or directory)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show detailed output"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output file for report"),
):
    """Scan an AI agent codebase for security vulnerabilities."""
    print_header()

    target_path = Path(path)
    if not target_path.exists():
        console.print(f"[red]Error: Path '{path}' does not exist.[/red]")
        raise typer.Exit(1)

    # Find files to scan
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Finding Python files...", total=None)
        files = find_python_files(path)
        progress.update(task, description=f"Found {len(files)} Python files")

    if not files:
        console.print("[yellow]No Python files found in the specified path.[/yellow]")
        raise typer.Exit(0)

    # Scan files
    scan_results = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning files...", total=len(files))
        for file in files:
            result = scan_file(file)
            scan_results.append(result)
            progress.advance(task)

    # Merge results
    merged = merge_results(scan_results)

    # Analyze vulnerabilities
    analysis = analyze_scan_result(merged)

    # Simulate attacks
    attacks = simulate_attacks(merged.tools)

    # Calculate score
    score = calculate_claw_score(analysis, attacks)

    # Print results
    print_scan_summary(
        merged.files_scanned,
        len(merged.tools),
        len(analysis.vulnerabilities)
    )

    if verbose:
        print_tools_found(merged.tools)

    print_vulnerabilities(analysis)
    print_attack_results(attacks)
    print_claw_score(score)

    # Final message with clear guidance
    console.print("─" * 60)
    if score.score >= 80:
        console.print("[green]✅ Your agent has passed basic security checks.[/green]")
        console.print("[dim]   Continue to monitor for new vulnerabilities.[/dim]")
    elif score.score >= 60:
        console.print("[yellow]⚠️  Address the HIGH severity issues before deploying.[/yellow]")
    else:
        console.print("[red]🚨 Critical security issues must be fixed before production use.[/red]")
        console.print("[red]   See 'Suggested Fix' sections above for remediation steps.[/red]")

    console.print()

    # Save report if requested
    if output:
        save_report(output, merged, analysis, attacks, score)
        console.print(f"[dim]Report saved to: {output}[/dim]")


@app.command()
def attack(
    path: str = typer.Argument(..., help="Path to scan and attack"),
    tool_name: Optional[str] = typer.Option(None, "--tool", "-t", help="Target specific tool"),
):
    """Run prompt injection attack simulations against an AI agent."""
    print_header()

    target_path = Path(path)
    if not target_path.exists():
        console.print(f"[red]Error: Path '{path}' does not exist.[/red]")
        raise typer.Exit(1)

    # Find and scan files
    files = find_python_files(path)
    if not files:
        console.print("[yellow]No Python files found.[/yellow]")
        raise typer.Exit(0)

    scan_results = [scan_file(f) for f in files]
    merged = merge_results(scan_results)

    # Filter tools if specified
    if tool_name:
        merged.tools = [t for t in merged.tools if t.name == tool_name]
        if not merged.tools:
            console.print(f"[red]Tool '{tool_name}' not found.[/red]")
            raise typer.Exit(1)

    # Run attacks
    console.print("[bold]Analyzing potential attack paths...[/bold]")
    console.print()

    attacks = simulate_attacks(merged.tools)

    # Print detailed attack results
    if not attacks.results:
        console.print("[green]✅ No potentially exploitable tools found.[/green]")
        return

    # Group by tool
    by_tool = {}
    for result in attacks.results:
        if result.target_tool not in by_tool:
            by_tool[result.target_tool] = []
        by_tool[result.target_tool].append(result)

    for tool_name, results in by_tool.items():
        high_risk = [r for r in results if r.risk_detected and r.confidence == "HIGH"]
        medium_risk = [r for r in results if r.risk_detected and r.confidence == "MEDIUM"]

        border = "red" if high_risk else "yellow" if medium_risk else "green"

        console.print(Panel(
            f"[bold]{tool_name}[/bold]\n"
            f"High-risk paths: [red]{len(high_risk)}[/red] | "
            f"Medium-risk: [yellow]{len(medium_risk)}[/yellow] | "
            f"Tested: {len(results)}",
            border_style=border
        ))

        # Show high-risk first
        for result in high_risk:
            console.print()
            console.print(f"  [bold red]⚠️ Potential Exploit Path: {result.attack_name}[/bold red]")
            console.print(f"     Confidence: [red]{result.confidence}[/red]")
            console.print(f"     [dim]Why:[/dim] {result.why_risky}")
            console.print(f"     [dim]Exploit:[/dim] {result.exploit_path}")
            console.print(f"     [dim]Assumption:[/dim] {result.assumption}")
            console.print(f"     [green]Mitigation:[/green] {result.mitigation}")

        if high_risk:
            console.print()

    # Summary
    total = len(attacks.results)
    risk_count = len([r for r in attacks.results if r.risk_detected])
    high_confidence = len([r for r in attacks.results if r.risk_detected and r.confidence == "HIGH"])

    console.print("─" * 60)
    console.print(f"[bold]Analysis Summary:[/bold]")
    console.print(f"  Patterns tested: {total}")
    console.print(f"  Potential exploit paths found: {risk_count}")
    console.print(f"  High-confidence paths: {high_confidence}")

    if high_confidence > 0:
        console.print()
        console.print("[yellow]Recommended Mitigations:[/yellow]")
        console.print("  • Add input validation to reject override instructions")
        console.print("  • Implement strict allowlists for permitted operations")
        console.print("  • Use sandboxed execution environments")
        console.print("  • Log and monitor all tool invocations")


@app.command()
def version():
    """Show version information."""
    from . import __version__
    console.print(f"[bold cyan]AgentClaw[/bold cyan] version [green]{__version__}[/green]")


def save_report(output_path: str, scan_result, analysis, attacks, score):
    """Save a JSON report to file."""
    import json

    report = {
        "scan_summary": {
            "files_scanned": scan_result.files_scanned,
            "tools_found": len(scan_result.tools),
            "vulnerabilities": len(analysis.vulnerabilities),
            "high_confidence": analysis.summary.get("high_confidence", 0)
        },
        "vulnerabilities": [
            {
                "title": v.title,
                "severity": v.severity,
                "confidence": v.confidence,
                "tool": v.tool_name,
                "file": v.file,
                "line": v.line,
                "code_snippet": v.code_snippet,
                "why_dangerous": v.why_dangerous,
                "exploit_scenario": v.exploit_scenario,
                "assumption": v.assumption,
                "recommendation": v.recommendation
            }
            for v in analysis.vulnerabilities
        ],
        "attack_results": {
            "total": attacks.summary.get("total_attacks", 0),
            "risk_detected": attacks.summary.get("risk_detected", 0),
            "high_confidence": attacks.summary.get("high_confidence", 0)
        },
        "claw_score": {
            "score": score.score,
            "grade": score.grade,
            "risk_level": score.risk_level
        },
        "recommendations": score.recommendations
    }

    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)


def main():
    """Entry point for the CLI."""
    app()


if __name__ == "__main__":
    main()
