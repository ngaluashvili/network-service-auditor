"""Unit tests for port_scanner.py using mocked Nmap scan results.

All scanner tests mock ``nmap.PortScanner`` so the entire test suite runs
deterministically offline without generating any network traffic.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import nmap
import pytest

import port_scanner


# ---------------------------------------------------------------------------
# Helpers for building realistic python-nmap mock objects
# ---------------------------------------------------------------------------


class FakeHostData(dict):
    """Minimal stand-in for python-nmap's PortScannerHostDict."""

    def __init__(
        self,
        *,
        state: str = "up",
        hostnames: list[dict[str, str]] | None = None,
        tcp: dict[int, dict[str, Any]] | None = None,
    ) -> None:
        super().__init__()
        self._state = state
        self._hostnames = hostnames or []
        self["status"] = {"state": state}
        self["hostnames"] = self._hostnames
        if tcp is not None:
            self["tcp"] = tcp

    def state(self) -> str:
        return self._state

    def hostnames(self) -> list[dict[str, str]]:
        return self._hostnames


def make_mock_scanner(
    scan_results_by_host: dict[str, dict[str, FakeHostData]],
) -> MagicMock:
    """Create a MagicMock mimicking nmap.PortScanner across sequential scans."""
    scanner = MagicMock(spec=nmap.PortScanner)
    current_hosts: dict[str, FakeHostData] = {}

    def fake_scan(hosts: str, ports: str, arguments: str = "") -> dict[str, Any]:
        nonlocal current_hosts
        current_hosts = scan_results_by_host.get(hosts, {})
        return {"scan": current_hosts}

    scanner.scan.side_effect = fake_scan
    scanner.all_hosts.side_effect = lambda: list(current_hosts.keys())
    scanner.__getitem__.side_effect = lambda host: current_hosts[host]
    return scanner


# ---------------------------------------------------------------------------
# CLI Argument Parsing & Input Validation Tests
# ---------------------------------------------------------------------------


class TestCliAndValidation:
    """Tests for parse_args(), validate_ports(), validate_target(), and load_targets()."""

    def test_parse_args_defaults_with_target(self) -> None:
        args = port_scanner.parse_args(["--target", "127.0.0.1"])
        assert args.target == "127.0.0.1"
        assert args.targets_file is None
        assert args.ports == "1-1024"
        assert args.rules == Path("rules.json")
        assert args.output is None
        assert args.report_format == "txt"

    def test_parse_args_mutually_exclusive_targets_rejected(self) -> None:
        with pytest.raises(SystemExit) as exc_info:
            port_scanner.parse_args(
                ["--target", "127.0.0.1", "--targets-file", "targets.txt"]
            )
        assert exc_info.value.code == 2

    def test_parse_args_requires_target_or_targets_file(self) -> None:
        with pytest.raises(SystemExit) as exc_info:
            port_scanner.parse_args([])
        assert exc_info.value.code == 2

    def test_parse_args_output_modes(self) -> None:
        bare_output = port_scanner.parse_args(
            ["--target", "127.0.0.1", "--output", "--format", "json"]
        )
        assert bare_output.output == port_scanner.AUTO_OUTPUT_SENTINEL
        assert bare_output.report_format == "json"

        explicit_output = port_scanner.parse_args(
            ["--target", "127.0.0.1", "--output", "reports/lab.csv", "--format", "csv"]
        )
        assert explicit_output.output == "reports/lab.csv"
        assert explicit_output.report_format == "csv"

    @pytest.mark.parametrize(
        "raw_ports,expected",
        [
            ("22", "22"),
            ("22-80", "22-80"),
            ("22,80,443", "22,80,443"),
            (" 22 , 80 , 8000-8080 ", "22,80,8000-8080"),
            ("1-65535", "1-65535"),
        ],
    )
    def test_validate_ports_valid(self, raw_ports: str, expected: str) -> None:
        assert port_scanner.validate_ports(raw_ports) == expected

    @pytest.mark.parametrize(
        "bad_ports",
        ["", "0", "65536", "100-50", "22,,80", "abc", "22-80-90", "-80"],
    )
    def test_validate_ports_invalid(self, bad_ports: str) -> None:
        with pytest.raises(ValueError):
            port_scanner.validate_ports(bad_ports)

    def test_parse_args_rejects_invalid_ports(self) -> None:
        with pytest.raises(SystemExit) as exc_info:
            port_scanner.parse_args(["--target", "127.0.0.1", "--ports", "100-50"])
        assert exc_info.value.code == 2

    @pytest.mark.parametrize(
        "bad_target",
        ["", "   ", "-sV", "--script=vuln", "127.0.0.1 -sS", "localhost\t80"],
    )
    def test_validate_target_rejects_unsafe_values(self, bad_target: str) -> None:
        with pytest.raises(ValueError):
            port_scanner.validate_target(bad_target)

    def test_load_targets_from_file_ignores_comments_blanks_and_duplicates(
        self, tmp_path: Path
    ) -> None:
        targets_file = tmp_path / "targets.txt"
        targets_file.write_text(
            "# Authorized local lab targets\n"
            "\n"
            "127.0.0.1\n"
            "localhost\n"
            "127.0.0.1\n"
            "   # Trailing comment\n",
            encoding="utf-8",
        )
        assert port_scanner.load_targets(None, targets_file) == [
            "127.0.0.1",
            "localhost",
        ]

    def test_load_targets_from_file_rejects_flag_like_entry(
        self, tmp_path: Path
    ) -> None:
        targets_file = tmp_path / "bad_targets.txt"
        targets_file.write_text("127.0.0.1\n-sS\n", encoding="utf-8")
        with pytest.raises(ValueError, match="line 2"):
            port_scanner.load_targets(None, targets_file)

    def test_load_targets_empty_file_raises_value_error(
        self, tmp_path: Path
    ) -> None:
        targets_file = tmp_path / "empty.txt"
        targets_file.write_text("# only comments\n\n", encoding="utf-8")
        with pytest.raises(ValueError, match="No valid targets"):
            port_scanner.load_targets(None, targets_file)


# ---------------------------------------------------------------------------
# Rules Loading & Service Matching Tests
# ---------------------------------------------------------------------------


class TestRulesAndEvaluation:
    """Tests for load_rules() and evaluate_service()."""

    def test_load_project_rules_json(self) -> None:
        rules_path = Path(__file__).resolve().parent.parent / "rules.json"
        rules = port_scanner.load_rules(rules_path)
        rule_ids = {rule.rule_id for rule in rules}
        assert {
            "SSH-001",
            "FTP-001",
            "TELNET-001",
            "HTTP-001",
            "HTTP-002",
            "SMB-001",
            "RDP-001",
            "FTP-002",
        }.issubset(rule_ids)

    def test_load_rules_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            port_scanner.load_rules(tmp_path / "missing.json")

    def test_load_rules_malformed_json(self, tmp_path: Path) -> None:
        bad_file = tmp_path / "bad.json"
        bad_file.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(json.JSONDecodeError):
            port_scanner.load_rules(bad_file)

    def test_load_rules_invalid_severity(self, tmp_path: Path) -> None:
        bad_rules = tmp_path / "bad_severity.json"
        bad_rules.write_text(
            json.dumps(
                {
                    "rules": [
                        {
                            "id": "BAD-001",
                            "name": "Bad Severity",
                            "pattern": "OpenSSH",
                            "severity": "CRITICAL",
                            "remediation": "Upgrade.",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="Invalid severity"):
            port_scanner.load_rules(bad_rules)

    def test_load_rules_invalid_regex(self, tmp_path: Path) -> None:
        bad_regex = tmp_path / "bad_regex.json"
        bad_regex.write_text(
            json.dumps(
                {
                    "rules": [
                        {
                            "id": "BAD-002",
                            "name": "Broken Regex",
                            "pattern": "[unclosed",
                            "severity": "LOW",
                            "remediation": "Fix regex.",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="Invalid regex pattern"):
            port_scanner.load_rules(bad_regex)

    def test_evaluate_service_matches_expected_banners(self) -> None:
        rules_path = Path(__file__).resolve().parent.parent / "rules.json"
        rules = port_scanner.load_rules(rules_path)

        # Outdated OpenSSH -> HIGH
        ssh_matches = port_scanner.evaluate_service("ssh", "OpenSSH", "7.4", rules)
        assert [r.rule_id for r in ssh_matches] == ["SSH-001"]

        # Modern OpenSSH -> Clean
        assert port_scanner.evaluate_service("ssh", "OpenSSH", "9.6p1", rules) == []

        # Outdated Apache httpd (space-separated Nmap format) -> MEDIUM
        apache_matches = port_scanner.evaluate_service(
            "http", "Apache httpd", "2.4.49", rules
        )
        assert [r.rule_id for r in apache_matches] == ["HTTP-001"]

        # Patched Apache httpd -> Clean
        assert (
            port_scanner.evaluate_service("http", "Apache httpd", "2.4.58", rules)
            == []
        )

        # Outdated nginx -> MEDIUM
        nginx_matches = port_scanner.evaluate_service("http", "nginx", "1.14.2", rules)
        assert [r.rule_id for r in nginx_matches] == ["HTTP-002"]

        # Exposed SMB and RDP -> MEDIUM
        smb_matches = port_scanner.evaluate_service("microsoft-ds", "", "", rules)
        assert [r.rule_id for r in smb_matches] == ["SMB-001"]

        rdp_matches = port_scanner.evaluate_service(
            "ms-wbt-server", "Microsoft Terminal Services", "", rules
        )
        assert [r.rule_id for r in rdp_matches] == ["RDP-001"]

    def test_evaluate_service_multi_rule_match_sorted_by_severity(self) -> None:
        rules_path = Path(__file__).resolve().parent.parent / "rules.json"
        rules = port_scanner.load_rules(rules_path)

        matches = port_scanner.evaluate_service("ftp", "vsftpd", "2.3.4", rules)
        assert [r.rule_id for r in matches] == ["FTP-001", "FTP-002"]
        assert [r.severity for r in matches] == ["HIGH", "LOW"]


# ---------------------------------------------------------------------------
# Scanner Orchestration & Host Handling Tests
# ---------------------------------------------------------------------------


class TestRunScan:
    """Tests for run_scan() with mocked nmap.PortScanner."""

    def test_localhost_resolution_and_multi_rule_no_double_counting(self) -> None:
        rules_path = Path(__file__).resolve().parent.parent / "rules.json"
        rules = port_scanner.load_rules(rules_path)

        mock_scanner = make_mock_scanner(
            {
                "localhost": {
                    "127.0.0.1": FakeHostData(
                        state="up",
                        hostnames=[{"name": "localhost", "type": "user"}],
                        tcp={
                            21: {
                                "state": "open",
                                "name": "ftp",
                                "product": "vsftpd",
                                "version": "2.3.4",
                            },
                            80: {
                                "state": "open",
                                "name": "http",
                                "product": "nginx",
                                "version": "1.26.0",
                            },
                            443: {
                                "state": "filtered",
                                "name": "https",
                                "product": "",
                                "version": "",
                            },
                        },
                    )
                }
            }
        )

        report = port_scanner.run_scan(
            targets=["localhost"],
            ports="21,80,443",
            rules=rules,
            scanner=mock_scanner,
        )

        mock_scanner.scan.assert_called_once_with(
            hosts="localhost", ports="21,80,443", arguments="-sV"
        )
        assert report.total_hosts_scanned == 1
        assert report.total_open_tcp_ports == 2  # filtered 443 excluded
        assert report.total_flagged_services == 1  # vsftpd counted once, not twice

        host = report.host_results[0]
        assert host.target == "localhost"
        assert host.resolved_ip == "127.0.0.1"
        assert host.status == "up"
        assert [rule.rule_id for rule in host.findings[0].matched_rules] == [
            "FTP-001",
            "FTP-002",
        ]
        assert host.findings[1].matched_rules == ()

    def test_host_up_with_zero_open_ports_and_down_host(self) -> None:
        mock_scanner = make_mock_scanner(
            {
                "127.0.0.1": {
                    "127.0.0.1": FakeHostData(
                        state="up",
                        tcp={
                            22: {"state": "closed", "name": "ssh"},
                        },
                    )
                },
                "192.0.2.99": {},  # Unreachable / down host
            }
        )

        report = port_scanner.run_scan(
            targets=["127.0.0.1", "192.0.2.99"],
            ports="22",
            rules=[],
            scanner=mock_scanner,
        )

        assert report.total_hosts_scanned == 2
        assert report.total_open_tcp_ports == 0
        assert report.total_flagged_services == 0

        up_host, down_host = report.host_results
        assert up_host.status == "up"
        assert up_host.findings == ()
        assert down_host.status == "down"
        assert down_host.resolved_ip is None


# ---------------------------------------------------------------------------
# Report Formatting, File Saving, and CLI Error Handling Tests
# ---------------------------------------------------------------------------


class TestReportingAndMain:
    """Tests for format_report(), save_report(), resolve_output_path(), and main()."""

    @pytest.fixture
    def sample_report(self) -> port_scanner.AuditReport:
        rules_path = Path(__file__).resolve().parent.parent / "rules.json"
        rules = port_scanner.load_rules(rules_path)
        ftp_matches = tuple(
            port_scanner.evaluate_service("ftp", "vsftpd", "2.3.4", rules)
        )
        return port_scanner.AuditReport(
            generated_at=datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc),
            ports="21,80",
            targets=("localhost", "192.0.2.99"),
            host_results=(
                port_scanner.HostScanResult(
                    target="localhost",
                    resolved_ip="127.0.0.1",
                    status="up",
                    findings=(
                        port_scanner.ServiceFinding(
                            port=21,
                            protocol="tcp",
                            state="open",
                            service="ftp",
                            product="vsftpd",
                            version="2.3.4",
                            banner="ftp vsftpd 2.3.4",
                            matched_rules=ftp_matches,
                        ),
                        port_scanner.ServiceFinding(
                            port=80,
                            protocol="tcp",
                            state="open",
                            service="http",
                            product="nginx",
                            version="1.26.0",
                            banner="http nginx 1.26.0",
                            matched_rules=(),
                        ),
                    ),
                ),
                port_scanner.HostScanResult(
                    target="192.0.2.99",
                    resolved_ip=None,
                    status="down",
                    error_message="Host appears down or unreachable.",
                ),
            ),
        )

    def test_format_txt_displays_all_rules_and_summary(
        self, sample_report: port_scanner.AuditReport
    ) -> None:
        text = port_scanner.format_report(sample_report, "txt")
        assert "NETWORK SERVICE AUDIT REPORT" in text
        assert "Host: localhost (127.0.0.1) [UP]" in text
        assert "[HIGH] FTP-001" in text
        assert "[LOW] FTP-002" in text
        assert "[OK] No watchlist rules triggered." in text
        assert "Host: 192.0.2.99 [DOWN]" in text
        assert "Total hosts scanned    : 2" in text
        assert "Total open TCP ports   : 2" in text
        assert "Total flagged services : 1" in text

    def test_format_json_structure_and_counts(
        self, sample_report: port_scanner.AuditReport
    ) -> None:
        raw_json = port_scanner.format_report(sample_report, "json")
        parsed = json.loads(raw_json)
        assert parsed["audit_header"]["ports"] == "21,80"
        assert parsed["summary"] == {
            "total_hosts_scanned": 2,
            "total_open_tcp_ports": 2,
            "total_flagged_services": 1,
        }
        ftp_service = parsed["hosts"][0]["open_services"][0]
        assert ftp_service["flagged"] is True
        assert ftp_service["highest_severity"] == "HIGH"
        assert [r["id"] for r in ftp_service["matched_rules"]] == [
            "FTP-001",
            "FTP-002",
        ]

    def test_format_csv_and_save_report_no_double_blank_lines(
        self, sample_report: port_scanner.AuditReport, tmp_path: Path
    ) -> None:
        csv_text = port_scanner.format_report(sample_report, "csv")
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        assert len(rows) == 3  # 2 open ports on localhost + 1 down host row

        ftp_row = rows[0]
        assert ftp_row["target"] == "localhost"
        assert ftp_row["resolved_ip"] == "127.0.0.1"
        assert ftp_row["flagged"] == "true"
        assert ftp_row["highest_severity"] == "HIGH"
        assert ftp_row["matched_rule_ids"] == "FTP-001; FTP-002"
        assert ftp_row["matched_severities"] == "HIGH; LOW"
        assert "[FTP-001]" in ftp_row["remediation"]
        assert "[FTP-002]" in ftp_row["remediation"]

        # Verify Windows-safe line endings (no \r\r\n or blank rows) on disk
        dest = tmp_path / "reports" / "audit.csv"
        saved = port_scanner.save_report(csv_text, dest)
        raw_bytes = saved.read_bytes()
        assert b"\r\r\n" not in raw_bytes
        assert b"\n\n" not in raw_bytes

    def test_resolve_output_path_auto_timestamped(self) -> None:
        stamp = datetime(2026, 12, 23, 8, 30, 15, tzinfo=timezone.utc)
        auto_path = port_scanner.resolve_output_path(
            port_scanner.AUTO_OUTPUT_SENTINEL, "json", stamp
        )
        assert auto_path == Path("audit_report_20261223_083015.json")

    def test_main_handles_missing_nmap_binary(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rules_path = Path(__file__).resolve().parent.parent / "rules.json"
        with patch(
            "port_scanner.nmap.PortScanner",
            side_effect=nmap.PortScannerError("nmap program was not found in path"),
        ):
            exit_code = port_scanner.main(
                ["--target", "127.0.0.1", "--rules", str(rules_path)]
            )

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Nmap execution failed" in captured.err
        assert "PATH" in captured.err

    def test_main_handles_keyboard_interrupt(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rules_path = Path(__file__).resolve().parent.parent / "rules.json"
        with patch("port_scanner.run_scan", side_effect=KeyboardInterrupt):
            exit_code = port_scanner.main(
                ["--target", "127.0.0.1", "--rules", str(rules_path)]
            )

        captured = capsys.readouterr()
        assert exit_code == 130
        assert "cancelled by user" in captured.err
