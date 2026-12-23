#!/usr/bin/env python3
"""Defensive Network Service Auditor CLI.

Audits authorized hosts for open TCP ports and service/version banners using
``python-nmap`` (``-sV``), compares detected banners against an external JSON
watchlist (``rules.json``), and renders reports in TXT, JSON, or CSV format.

Authorized Lab Use Only:
    Run this tool strictly against hosts and networks you own or have explicit
    written permission to audit.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass, field
from datetime import datetime
import io
import json
from pathlib import Path
import re
import sys
from typing import Any

import nmap

VALID_SEVERITIES: tuple[str, ...] = ("HIGH", "MEDIUM", "LOW")
SEVERITY_RANK: dict[str, int] = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SUPPORTED_FORMATS: tuple[str, ...] = ("txt", "json", "csv")
DEFAULT_PORTS: str = "1-1024"
DEFAULT_RULES_PATH: str = "rules.json"
AUTO_OUTPUT_SENTINEL: str = "__AUTO_TIMESTAMPED_OUTPUT__"


@dataclass(frozen=True)
class Rule:
    """Single compiled service-version watchlist rule."""

    rule_id: str
    name: str
    pattern: re.Pattern[str]
    raw_pattern: str
    severity: str
    remediation: str


@dataclass(frozen=True)
class ServiceFinding:
    """Represents a single open TCP service and any matched watchlist rules."""

    port: int
    protocol: str
    state: str
    service: str
    product: str
    version: str
    banner: str
    matched_rules: tuple[Rule, ...] = field(default_factory=tuple)

    @property
    def is_flagged(self) -> bool:
        """Return True if at least one watchlist rule matched this service."""
        return bool(self.matched_rules)

    @property
    def highest_severity(self) -> str | None:
        """Return the highest severity among matched rules, or None."""
        if not self.matched_rules:
            return None
        return min(
            (rule.severity for rule in self.matched_rules),
            key=lambda sev: SEVERITY_RANK[sev],
        )


@dataclass(frozen=True)
class HostScanResult:
    """Represents the scan outcome for a single requested target."""

    target: str
    resolved_ip: str | None
    status: str
    findings: tuple[ServiceFinding, ...] = field(default_factory=tuple)
    error_message: str | None = None


@dataclass(frozen=True)
class AuditReport:
    """Aggregated report containing audit metadata, host results, and totals."""

    generated_at: datetime
    ports: str
    targets: tuple[str, ...]
    host_results: tuple[HostScanResult, ...]

    @property
    def timestamp_display(self) -> str:
        """Human-readable timestamp string for headers and CSV rows."""
        return self.generated_at.isoformat(timespec="seconds")

    @property
    def total_hosts_scanned(self) -> int:
        """Total number of hosts included in the audit report."""
        return len(self.host_results)

    @property
    def total_open_tcp_ports(self) -> int:
        """Total number of open TCP services discovered across all hosts."""
        return sum(len(host.findings) for host in self.host_results)

    @property
    def total_flagged_services(self) -> int:
        """Total number of unique open services matching one or more rules."""
        return sum(
            1
            for host in self.host_results
            for finding in host.findings
            if finding.is_flagged
        )


def validate_ports(port_spec: str) -> str:
    """Validate and normalize an Nmap TCP port specification.

    Accepts single ports (``22``), ranges (``1-1024``), comma-separated lists
    (``22,80,443``), or mixed combinations (``22,80,8000-8080``).

    Args:
        port_spec: Raw port specification string.

    Returns:
        Normalized comma-separated port specification string.

    Raises:
        ValueError: If the specification is empty, malformed, or out of range.
    """
    cleaned = port_spec.strip()
    if not cleaned:
        raise ValueError("Port specification cannot be empty.")

    normalized_tokens: list[str] = []
    for raw_token in cleaned.split(","):
        token = raw_token.strip()
        if not token:
            raise ValueError(
                f"Invalid port specification '{port_spec}': empty port entry."
            )

        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                raise ValueError(
                    f"Invalid port range '{token}': expected 'start-end' integers."
                )
            start_port, end_port = int(parts[0]), int(parts[1])
            if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
                raise ValueError(
                    f"Invalid port range '{token}': ports must be between 1 and 65535."
                )
            if start_port > end_port:
                raise ValueError(
                    f"Invalid port range '{token}': start port must be <= end port."
                )
            normalized_tokens.append(f"{start_port}-{end_port}")
        else:
            if not token.isdigit():
                raise ValueError(
                    f"Invalid port '{token}': must be an integer between 1 and 65535."
                )
            port_num = int(token)
            if not 1 <= port_num <= 65535:
                raise ValueError(
                    f"Invalid port '{token}': must be between 1 and 65535."
                )
            normalized_tokens.append(str(port_num))

    return ",".join(normalized_tokens)


def validate_target(raw_target: str) -> str:
    """Validate a single scan target to prevent malformed or flag-like inputs.

    Rejects empty strings, values containing whitespace, and values starting
    with ``-`` so user input is never misinterpreted as an Nmap CLI option.

    Args:
        raw_target: Target IP address or hostname string.

    Returns:
        Validated target string.

    Raises:
        ValueError: If the target is empty, contains whitespace, or starts with '-'.
    """
    if not raw_target or not raw_target.strip():
        raise ValueError("Target cannot be empty.")
    if any(ch.isspace() for ch in raw_target):
        raise ValueError(
            f"Invalid target '{raw_target}': whitespace is not allowed."
        )
    if raw_target.startswith("-"):
        raise ValueError(
            f"Invalid target '{raw_target}': targets cannot start with '-'."
        )
    return raw_target


def _ports_arg_type(port_spec: str) -> str:
    """Argparse type adapter that converts ValueError into ArgumentTypeError."""
    try:
        return validate_ports(port_spec)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse and validate CLI arguments.

    Args:
        argv: Optional list of CLI argument strings (defaults to ``sys.argv[1:]``).

    Returns:
        Populated ``argparse.Namespace``.
    """
    parser = argparse.ArgumentParser(
        prog="port_scanner.py",
        description=(
            "Defensive network service auditor using Nmap (-sV) and an "
            "external JSON rule watchlist. Authorized lab use only."
        ),
    )

    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--target",
        type=str,
        help="Single target IP address or hostname (e.g., 127.0.0.1 or localhost).",
    )
    target_group.add_argument(
        "--targets-file",
        type=Path,
        help=(
            "Path to a newline-separated file of targets "
            "(blank lines and '#' comments are ignored)."
        ),
    )

    parser.add_argument(
        "--ports",
        type=_ports_arg_type,
        default=DEFAULT_PORTS,
        help=(
            f"TCP ports to audit (default: {DEFAULT_PORTS}). "
            "Supports ranges (22-80) or comma lists (22,80,443)."
        ),
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=Path(DEFAULT_RULES_PATH),
        help=f"Path to the JSON watchlist file (default: {DEFAULT_RULES_PATH}).",
    )
    parser.add_argument(
        "--output",
        nargs="?",
        const=AUTO_OUTPUT_SENTINEL,
        default=None,
        help=(
            "Optional report output path. Omit to print to terminal only; "
            "pass --output with no path to save a timestamped report; "
            "or pass an explicit file path (e.g., reports/audit.json)."
        ),
    )
    parser.add_argument(
        "--format",
        dest="report_format",
        choices=SUPPORTED_FORMATS,
        default="txt",
        help="Output report format: txt, json, or csv (default: txt).",
    )

    return parser.parse_args(argv)


def load_rules(rules_path: Path) -> list[Rule]:
    """Load, schema-validate, and compile watchlist rules from a JSON file.

    Args:
        rules_path: Path to the JSON rules watchlist.

    Returns:
        List of compiled ``Rule`` objects.

    Raises:
        FileNotFoundError: If ``rules_path`` does not exist.
        json.JSONDecodeError: If the file contains invalid JSON.
        ValueError: If the schema, severity, or regex pattern is invalid.
    """
    with rules_path.open("r", encoding="utf-8") as handle:
        raw_data = json.load(handle)

    if not isinstance(raw_data, dict) or not isinstance(raw_data.get("rules"), list):
        raise ValueError(
            f"Malformed rules file '{rules_path}': expected a top-level "
            "JSON object with a 'rules' list."
        )

    required_fields = ("id", "name", "pattern", "severity", "remediation")
    compiled_rules: list[Rule] = []

    for index, entry in enumerate(raw_data["rules"], start=1):
        if not isinstance(entry, dict):
            raise ValueError(
                f"Malformed rule at index {index} in '{rules_path}': "
                "expected a JSON object."
            )

        for field_name in required_fields:
            value = entry.get(field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Malformed rule at index {index} in '{rules_path}': "
                    f"missing or empty string field '{field_name}'."
                )

        rule_id = entry["id"].strip()
        severity = entry["severity"].strip().upper()
        if severity not in VALID_SEVERITIES:
            allowed = ", ".join(VALID_SEVERITIES)
            raise ValueError(
                f"Invalid severity '{entry['severity']}' in rule '{rule_id}': "
                f"expected one of {allowed}."
            )

        raw_pattern = entry["pattern"]
        try:
            compiled_pattern = re.compile(raw_pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(
                f"Invalid regex pattern in rule '{rule_id}': {exc}"
            ) from exc

        compiled_rules.append(
            Rule(
                rule_id=rule_id,
                name=entry["name"].strip(),
                pattern=compiled_pattern,
                raw_pattern=raw_pattern,
                severity=severity,
                remediation=entry["remediation"].strip(),
            )
        )

    return compiled_rules


def load_targets(
    target: str | None,
    targets_file: Path | None,
) -> list[str]:
    """Load and validate scan targets from either ``--target`` or ``--targets-file``.

    Args:
        target: Single target string passed via ``--target``.
        targets_file: File path passed via ``--targets-file``.

    Returns:
        Deduplicated list of validated target strings in original order.

    Raises:
        FileNotFoundError: If ``targets_file`` does not exist.
        ValueError: If target inputs are missing, empty, or invalid.
    """
    if target is not None and targets_file is not None:
        raise ValueError("Specify either --target or --targets-file, not both.")
    if target is None and targets_file is None:
        raise ValueError("Either --target or --targets-file must be provided.")

    if target is not None:
        return [validate_target(target)]

    assert targets_file is not None
    targets: list[str] = []
    seen: set[str] = set()

    with targets_file.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            try:
                validated = validate_target(stripped)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid target on line {line_number} of '{targets_file}': {exc}"
                ) from exc

            if validated not in seen:
                seen.add(validated)
                targets.append(validated)

    if not targets:
        raise ValueError(f"No valid targets found in '{targets_file}'.")

    return targets


def build_service_banner(service: str, product: str, version: str) -> str:
    """Combine Nmap service, product, and version fields into a clean banner string."""
    parts = [
        part.strip()
        for part in (service, product, version)
        if part and part.strip()
    ]
    return " ".join(parts)


def evaluate_service(
    service: str,
    product: str,
    version: str,
    rules: list[Rule],
) -> list[Rule]:
    """Evaluate a detected service banner against compiled watchlist rules.

    Args:
        service: Nmap service name (e.g., ``ssh``, ``http``, ``microsoft-ds``).
        product: Nmap product name (e.g., ``OpenSSH``, ``Apache httpd``).
        version: Nmap version string (e.g., ``7.4``, ``2.2.22``).
        rules: List of compiled ``Rule`` objects.

    Returns:
        Matched ``Rule`` list ordered from highest to lowest severity.
    """
    banner = build_service_banner(service, product, version)
    if not banner:
        return []

    matches = [rule for rule in rules if rule.pattern.search(banner)]
    matches.sort(key=lambda rule: SEVERITY_RANK[rule.severity])
    return matches


def _get_host_state(host_data: Any) -> str:
    """Safely extract host state from a python-nmap host object or dict mock."""
    state_method = getattr(host_data, "state", None)
    if callable(state_method):
        return str(state_method()).lower()
    if isinstance(host_data, dict):
        status = host_data.get("status", {})
        if isinstance(status, dict):
            return str(status.get("state", "unknown")).lower()
    return "unknown"


def _get_hostnames(host_data: Any) -> set[str]:
    """Safely extract lowercase hostnames reported by Nmap for a scanned host."""
    names: set[str] = set()
    hostnames_method = getattr(host_data, "hostnames", None)
    raw_hostnames = (
        hostnames_method()
        if callable(hostnames_method)
        else host_data.get("hostnames", [])
        if isinstance(host_data, dict)
        else []
    )
    if isinstance(raw_hostnames, list):
        for entry in raw_hostnames:
            if isinstance(entry, dict) and entry.get("name"):
                names.add(str(entry["name"]).strip().lower())
    return names


def _get_tcp_ports(host_data: Any) -> dict[int, dict[str, Any]]:
    """Safely extract the TCP port map from a python-nmap host object or dict."""
    if isinstance(host_data, dict):
        tcp_section = host_data.get("tcp", {})
        if isinstance(tcp_section, dict):
            return {int(port): info for port, info in tcp_section.items()}
    return {}


def _select_scanned_hosts(
    target: str,
    scanner: nmap.PortScanner,
) -> list[str]:
    """Match Nmap's scanned host keys to the requested target cleanly.

    When scanning a hostname such as ``localhost``, ``scanner.all_hosts()``
    returns the resolved IP (e.g., ``127.0.0.1``) rather than ``localhost``.
    This helper resolves exact IP matches, hostname matches, and single-host
    resolutions so valid targets are never falsely reported as down.
    """
    scanned_hosts = list(scanner.all_hosts())
    if not scanned_hosts:
        return []

    if target in scanned_hosts:
        return [target]

    target_lower = target.lower()
    hostname_matches = [
        host
        for host in scanned_hosts
        if target_lower in _get_hostnames(scanner[host])
    ]
    if hostname_matches:
        return hostname_matches

    return scanned_hosts


def run_scan(
    targets: list[str],
    ports: str,
    rules: list[Rule],
    scanner: nmap.PortScanner | None = None,
) -> AuditReport:
    """Run Nmap service/version detection (``-sV``) across all requested targets.

    Args:
        targets: Validated list of target IPs or hostnames.
        ports: Validated TCP port specification string.
        rules: Compiled watchlist rules to evaluate against open services.
        scanner: Optional ``nmap.PortScanner`` instance for dependency injection
            in unit tests.

    Returns:
        Completed ``AuditReport`` with per-host findings and summary counts.

    Raises:
        nmap.PortScannerError: If the OS ``nmap`` binary is missing or fails.
    """
    active_scanner = scanner if scanner is not None else nmap.PortScanner()
    host_results: list[HostScanResult] = []

    for target in targets:
        active_scanner.scan(hosts=target, ports=ports, arguments="-sV")
        matched_hosts = _select_scanned_hosts(target, active_scanner)

        if not matched_hosts:
            host_results.append(
                HostScanResult(
                    target=target,
                    resolved_ip=None,
                    status="down",
                    error_message="Host appears down or unreachable.",
                )
            )
            continue

        for resolved_ip in matched_hosts:
            host_data = active_scanner[resolved_ip]
            state = _get_host_state(host_data)
            if state != "up":
                host_results.append(
                    HostScanResult(
                        target=target,
                        resolved_ip=resolved_ip,
                        status=state or "down",
                        error_message=f"Host reported state '{state or 'down'}'.",
                    )
                )
                continue

            findings: list[ServiceFinding] = []
            for port_num, port_info in sorted(_get_tcp_ports(host_data).items()):
                port_state = str(port_info.get("state", "")).lower()
                if port_state != "open":
                    continue

                service = str(port_info.get("name", "")).strip()
                product = str(port_info.get("product", "")).strip()
                version = str(port_info.get("version", "")).strip()
                banner = build_service_banner(service, product, version)
                matched_rules = tuple(
                    evaluate_service(service, product, version, rules)
                )

                findings.append(
                    ServiceFinding(
                        port=port_num,
                        protocol="tcp",
                        state=port_state,
                        service=service,
                        product=product,
                        version=version,
                        banner=banner,
                        matched_rules=matched_rules,
                    )
                )

            host_results.append(
                HostScanResult(
                    target=target,
                    resolved_ip=resolved_ip,
                    status="up",
                    findings=tuple(findings),
                )
            )

    return AuditReport(
        generated_at=datetime.now().astimezone(),
        ports=ports,
        targets=tuple(targets),
        host_results=tuple(host_results),
    )


def _format_txt(report: AuditReport) -> str:
    """Render an AuditReport as a human-readable plain-text report."""
    divider = "=" * 72
    sub_divider = "-" * 72
    lines: list[str] = [
        divider,
        "NETWORK SERVICE AUDIT REPORT",
        divider,
        f"Generated : {report.timestamp_display}",
        f"Targets   : {', '.join(report.targets)}",
        f"Ports     : {report.ports}",
        sub_divider,
    ]

    for host in report.host_results:
        host_label = (
            f"{host.target} ({host.resolved_ip})"
            if host.resolved_ip and host.resolved_ip != host.target
            else host.target
        )
        lines.append("")
        lines.append(f"Host: {host_label} [{host.status.upper()}]")

        if host.status != "up":
            message = host.error_message or "Host appears down or unreachable."
            lines.append(f"  {message}")
            continue

        if not host.findings:
            lines.append(f"  No open TCP ports detected in range {report.ports}.")
            continue

        for finding in host.findings:
            service_label = finding.service or "unknown"
            product_label = finding.product or "n/a"
            version_label = finding.version or "n/a"
            lines.append(
                f"  Port {finding.port}/{finding.protocol} | {finding.state} | "
                f"service={service_label} | product={product_label} | "
                f"version={version_label}"
            )
            if finding.matched_rules:
                for rule in finding.matched_rules:
                    lines.append(
                        f"    [{rule.severity}] {rule.rule_id} - {rule.name}"
                    )
                    lines.append(f"      Remediation: {rule.remediation}")
            else:
                lines.append("    [OK] No watchlist rules triggered.")

    lines.extend(
        [
            "",
            sub_divider,
            "AUDIT SUMMARY",
            sub_divider,
            f"Total hosts scanned    : {report.total_hosts_scanned}",
            f"Total open TCP ports   : {report.total_open_tcp_ports}",
            f"Total flagged services : {report.total_flagged_services}",
            divider,
        ]
    )
    return "\n".join(lines)


def _format_json(report: AuditReport) -> str:
    """Render an AuditReport as formatted JSON."""
    payload: dict[str, Any] = {
        "audit_header": {
            "generated_at": report.timestamp_display,
            "targets_requested": list(report.targets),
            "ports": report.ports,
        },
        "hosts": [
            {
                "target": host.target,
                "resolved_ip": host.resolved_ip,
                "status": host.status,
                "error_message": host.error_message,
                "open_services": [
                    {
                        "port": finding.port,
                        "protocol": finding.protocol,
                        "state": finding.state,
                        "service": finding.service,
                        "product": finding.product,
                        "version": finding.version,
                        "banner": finding.banner,
                        "flagged": finding.is_flagged,
                        "highest_severity": finding.highest_severity,
                        "matched_rules": [
                            {
                                "id": rule.rule_id,
                                "name": rule.name,
                                "severity": rule.severity,
                                "remediation": rule.remediation,
                            }
                            for rule in finding.matched_rules
                        ],
                    }
                    for finding in host.findings
                ],
            }
            for host in report.host_results
        ],
        "summary": {
            "total_hosts_scanned": report.total_hosts_scanned,
            "total_open_tcp_ports": report.total_open_tcp_ports,
            "total_flagged_services": report.total_flagged_services,
        },
    }
    return json.dumps(payload, indent=2)


def _format_csv(report: AuditReport) -> str:
    """Render an AuditReport as RFC 4180 CSV (one row per open TCP service)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        [
            "generated_at",
            "target",
            "resolved_ip",
            "host_status",
            "port",
            "protocol",
            "state",
            "service",
            "product",
            "version",
            "banner",
            "flagged",
            "highest_severity",
            "matched_rule_ids",
            "matched_rule_names",
            "matched_severities",
            "remediation",
        ]
    )

    for host in report.host_results:
        if not host.findings:
            writer.writerow(
                [
                    report.timestamp_display,
                    host.target,
                    host.resolved_ip or "",
                    host.status,
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "false",
                    "",
                    "",
                    "",
                    "",
                    host.error_message or "",
                ]
            )
            continue

        for finding in host.findings:
            rule_ids = "; ".join(rule.rule_id for rule in finding.matched_rules)
            rule_names = "; ".join(rule.name for rule in finding.matched_rules)
            severities = "; ".join(rule.severity for rule in finding.matched_rules)
            remediations = " | ".join(
                f"[{rule.rule_id}] {rule.remediation}"
                for rule in finding.matched_rules
            )
            writer.writerow(
                [
                    report.timestamp_display,
                    host.target,
                    host.resolved_ip or "",
                    host.status,
                    finding.port,
                    finding.protocol,
                    finding.state,
                    finding.service,
                    finding.product,
                    finding.version,
                    finding.banner,
                    str(finding.is_flagged).lower(),
                    finding.highest_severity or "",
                    rule_ids,
                    rule_names,
                    severities,
                    remediations,
                ]
            )

    return buffer.getvalue().rstrip("\n")


def format_report(report: AuditReport, report_format: str) -> str:
    """Format an ``AuditReport`` into ``txt``, ``json``, or ``csv``.

    Args:
        report: Completed ``AuditReport`` object.
        report_format: Output format name (``txt``, ``json``, or ``csv``).

    Returns:
        Formatted report string.

    Raises:
        ValueError: If ``report_format`` is unsupported.
    """
    normalized = report_format.strip().lower()
    if normalized == "txt":
        return _format_txt(report)
    if normalized == "json":
        return _format_json(report)
    if normalized == "csv":
        return _format_csv(report)
    raise ValueError(
        f"Unsupported format '{report_format}'. Expected one of: "
        f"{', '.join(SUPPORTED_FORMATS)}."
    )


def resolve_output_path(
    output_arg: str | None,
    report_format: str,
    generated_at: datetime,
) -> Path | None:
    """Resolve the destination path from the ``--output`` CLI argument.

    - ``None`` -> terminal output only (returns ``None``).
    - ``AUTO_OUTPUT_SENTINEL`` -> timestamped filename matching ``report_format``.
    - Explicit path string -> returns ``Path(output_arg)``.
    """
    if output_arg is None:
        return None
    if output_arg == AUTO_OUTPUT_SENTINEL:
        stamp = generated_at.strftime("%Y%m%d_%H%M%S")
        return Path(f"audit_report_{stamp}.{report_format}")
    if not output_arg.strip():
        raise ValueError("Output path cannot be empty.")
    return Path(output_arg)


def save_report(content: str, output_path: Path) -> Path:
    """Write formatted report content safely to disk using UTF-8 encoding.

    Automatically creates missing parent directories before writing.

    Args:
        content: Formatted report text.
        output_path: Destination file path.

    Returns:
        The written ``Path`` object.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        handle.write(content)
        if content and not content.endswith("\n"):
            handle.write("\n")
    return output_path


def main(argv: list[str] | None = None) -> int:
    """CLI entry point orchestrating validation, scanning, auditing, and output.

    Args:
        argv: Optional list of CLI argument strings for programmatic/test runs.

    Returns:
        POSIX-style exit code (0 = success, 1 = runtime/input error, 130 = Ctrl+C).
    """
    try:
        args = parse_args(argv)
        targets = load_targets(args.target, args.targets_file)
        rules = load_rules(args.rules)
        report = run_scan(targets=targets, ports=args.ports, rules=rules)
        rendered = format_report(report, args.report_format)

        print(rendered)

        output_path = resolve_output_path(
            args.output,
            args.report_format,
            report.generated_at,
        )
        if output_path is not None:
            saved_path = save_report(rendered, output_path)
            print(f"\nReport saved to: {saved_path}", file=sys.stderr)

        return 0
    except KeyboardInterrupt:
        print("\n[!] Audit cancelled by user (Ctrl+C).", file=sys.stderr)
        return 130
    except nmap.PortScannerError as exc:
        print(
            f"[ERROR] Nmap execution failed: {exc}\n"
            "Verify that the OS 'nmap' binary is installed and available on your PATH.",
            file=sys.stderr,
        )
        return 1
    except FileNotFoundError as exc:
        print(f"[ERROR] File not found: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(
            f"[ERROR] Failed to parse JSON rules file (line {exc.lineno}, col {exc.colno}): "
            f"{exc.msg}",
            file=sys.stderr,
        )
        return 1
    except (ValueError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
