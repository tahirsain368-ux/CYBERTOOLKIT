"""
TAHIR-SAIN0 — Advanced All-in-One Cybersecurity & Digital Intelligence Toolkit
Tagline: "Explore. Investigate. Analyze. Secure."
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from core.config import Settings
from core.logger import get_logger
from core.reporter import generate_report
from modules.digital_forensics.file_forensics import find_duplicate_files, inspect_file_evidence
from modules.domain_dns.dns_intel import analyze_domain
from modules.image_forensics.forensics import inspect_image
from modules.ip_intelligence.ip_intel import analyze_ip
from modules.mobile_audit.adb_audit import audit_android_device
from modules.network_discovery.net_scan import discover_network
from modules.osint.osint_intel import check_email_breaches, investigate_username
from modules.password_lab.pw_lab import analyze_password
from modules.security_doctor.doctor import run_diagnostics
from modules.username_email.finder import analyze_email, find_username_profiles
from modules.web_footprint.footprint import analyze_web_footprint
from modules.website_audit.web_audit import audit_website

console = Console()

MENU_ITEMS = [
    ("1", "IP Intelligence"),
    ("2", "Image Forensics"),
    ("3", "OSINT Intelligence"),
    ("4", "Username & Email Finder"),
    ("5", "Network Device Discovery"),
    ("6", "Mobile Device Audit"),
    ("7", "Website Security Audit"),
    ("8", "Password Security Lab"),
    ("9", "Domain & DNS Intelligence"),
    ("10", "Digital Forensics"),
    ("11", "Web Footprint"),
    ("12", "Security Doctor"),
    ("13", "Reports Manager"),
    ("14", "Settings"),
    ("15", "Exit"),
]


def render_dashboard(settings: Settings) -> None:
    diag = run_diagnostics(settings)
    api_summary = ", ".join(
        f"{k}: {'OK' if v else 'Not Set'}" for k, v in settings.api_status().items()
    )
    header_text = (
        f"[bold cyan]{settings.app_name}[/bold cyan] v{settings.version}\n"
        f"[italic]{settings.tagline}[/italic]\n"
        f"OS: {platform.system()} {platform.release()} | Python: {sys.version.split()[0]} | "
        f"Health: [{'green' if diag['health'] == 'HEALTHY' else 'yellow'}]{diag['health']}[/]\n"
        f"APIs: {api_summary}"
    )
    console.print(Panel(header_text, border_style="cyan", title="Cybersecurity & Digital Intelligence"))

    menu_table = Table(show_header=True, header_style="bold blue", title="Main Menu")
    menu_table.add_column("#", width=4, justify="right")
    menu_table.add_column("Module / Action")
    for num, label in MENU_ITEMS:
        menu_table.add_row(num, label)
    console.print(menu_table)


def _offer_report_export(module_name: str, data: dict[str, Any], settings: Settings) -> None:
    console.print_json(json.dumps(data, default=str))
    if Confirm.ask("Save report to file?", default=False):
        fmt = Prompt.ask("Format", choices=["json", "txt", "csv", "html"], default="json")
        out_path = generate_report(module_name, data, fmt=fmt, reports_dir=settings.reports_dir)
        console.print(f"[green]Report saved:[/green] {out_path}")


def handle_choice(choice: str, settings: Settings) -> bool:
    logger = get_logger()
    try:
        if choice == "1":
            ip_val = Prompt.ask("Enter IPv4/IPv6 (blank for public IP)", default="")
            res = analyze_ip(ip_val or None, settings)
            _offer_report_export("ip_intelligence", res, settings)
        elif choice == "2":
            img_path = Prompt.ask("Path to image file")
            res = inspect_image(img_path)
            _offer_report_export("image_forensics", res, settings)
        elif choice == "3":
            mode = Prompt.ask("Check type", choices=["username", "breach"], default="username")
            if mode == "username":
                uname = Prompt.ask("Username")
                res = investigate_username(uname, settings)
            else:
                email = Prompt.ask("Email address")
                res = check_email_breaches(email, settings)
            _offer_report_export("osint_intelligence", res, settings)
        elif choice == "4":
            mode = Prompt.ask("Mode", choices=["username", "email"], default="email")
            if mode == "email":
                email = Prompt.ask("Email address")
                res = analyze_email(email, settings.wordlists_dir)
            else:
                uname = Prompt.ask("Username")
                res = find_username_profiles(uname, settings)
            _offer_report_export("username_email_finder", res, settings)
        elif choice == "5":
            target = Prompt.ask("Target IP for authorized port check (optional)", default="")
            auth = False
            if target.strip():
                auth = Confirm.ask("Confirm you have authorization to scan this host?", default=False)
            res = discover_network(target.strip() or None, authorized=auth)
            _offer_report_export("network_discovery", res, settings)
        elif choice == "6":
            pkgs = Confirm.ask("Include installed package list (requires authorization)?", default=False)
            res = audit_android_device(include_packages=pkgs, authorized=pkgs)
            _offer_report_export("mobile_device_audit", res, settings)
        elif choice == "7":
            url = Prompt.ask("Target URL (passive header & TLS audit)")
            res = audit_website(url, settings)
            _offer_report_export("website_security_audit", res, settings)
        elif choice == "8":
            pw = Prompt.ask("Test password (synthetic/lab only)", password=True)
            res = analyze_password(pw, wordlist_dir=settings.wordlists_dir)
            _offer_report_export("password_security_lab", res, settings)
        elif choice == "9":
            dom = Prompt.ask("Domain name (e.g., example.com)")
            res = analyze_domain(dom, settings)
            _offer_report_export("domain_dns_intelligence", res, settings)
        elif choice == "10":
            mode = Prompt.ask("Forensics mode", choices=["file", "duplicates"], default="file")
            if mode == "file":
                fpath = Prompt.ask("File path")
                exp = Prompt.ask("Expected SHA256 (optional)", default="")
                res = inspect_file_evidence(fpath, exp.strip() or None)
            else:
                dpath = Prompt.ask("Directory path")
                res = find_duplicate_files(dpath)
            _offer_report_export("digital_forensics", res, settings)
        elif choice == "11":
            url = Prompt.ask("Target website URL")
            res = analyze_web_footprint(url, settings)
            _offer_report_export("web_footprint", res, settings)
        elif choice == "12":
            res = run_diagnostics(settings)
            _offer_report_export("security_doctor", res, settings)
        elif choice == "13":
            files = sorted(settings.reports_dir.glob("*"))
            if not files:
                console.print("[yellow]No reports found yet.[/yellow]")
            else:
                for f in files:
                    console.print(f"- {f.name} ({f.stat().st_size} bytes)")
        elif choice == "14":
            timeout_str = Prompt.ask("Default HTTP timeout (seconds)", default=str(settings.default_timeout))
            settings.default_timeout = float(timeout_str)
            saved = settings.save_preferences()
            console.print(f"[green]Saved settings to {saved}[/green]")
        elif choice == "15":
            console.print("[cyan]Exiting TAHIR-SAIN0. Stay secure.[/cyan]")
            return False
        else:
            console.print("[red]Invalid menu option.[/red]")
    except Exception as exc:
        logger.exception("Error executing menu option %s", choice)
        console.print(f"[red]Error:[/red] {exc}")
    return True


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TAHIR-SAIN0 Cybersecurity & Digital Intelligence Toolkit")
    parser.add_argument("--doctor", action="store_true", help="Run Security Doctor diagnostics and exit")
    parser.add_argument("--version", action="store_true", help="Print toolkit version and exit")
    args = parser.parse_args(argv)

    settings = Settings.load()
    if args.version:
        console.print(f"{settings.app_name} v{settings.version} — {settings.tagline}")
        return 0
    if args.doctor:
        console.print_json(json.dumps(run_diagnostics(settings), indent=2))
        return 0

    running = True
    while running:
        render_dashboard(settings)
        choice = Prompt.ask("Select option", choices=[item[0] for item in MENU_ITEMS], default="15")
        running = handle_choice(choice, settings)
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
