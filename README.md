# Network Service Auditor

A defensive Python CLI tool for auditing authorized hosts for open TCP ports and exposed or outdated service banners. It wraps `python-nmap` (`-sV` service/version detection), evaluates discovered services against an external JSON watchlist (`rules.json`), and outputs structured reports in **TXT**, **JSON**, or **CSV** format.

> **Authorized Lab Use Only:** This tool is strictly for defensive auditing, asset inventory, and learning on hosts and networks you own or have explicit written authorization to test (such as `127.0.0.1` or an isolated home lab). Never scan external or public IP addresses without permission.

---

## Features

- **Service & Version Auditing (`-sV`):** Extracts open TCP ports, service names, products, and version strings while gracefully handling unreachable/down hosts and hostname-to-IP resolution (e.g., `localhost` → `127.0.0.1`).
- **External Data-Driven Watchlist (`rules.json`):** Flags outdated or high-risk service banners (`HIGH`, `MEDIUM`, `LOW`) with actionable remediation guidance—including OpenSSH, Apache HTTP Server, nginx, vsftpd, Telnet, FTP, SMB (`microsoft-ds`), and RDP (`ms-wbt-server`).
- **Multi-Rule Reporting Without Double-Counting:** Displays every matched rule for a port across `txt`, `json`, and `csv` reports while counting each flagged service once in summary metrics.
- **Defensive Input Validation:** Validates port ranges (`1–65535`) and rejects malformed or flag-like target entries (whitespace or leading `-`) before invoking Nmap.
- **Offline CI Test Suite:** Includes 42 mocked `pytest` unit tests covering CLI parsing, rule matching, scan orchestration, error handling, and report generation with zero live network traffic.

---

## Project Structure

```text
network-service-auditor/
├── .github/
│   └── workflows/
│       └── tests.yml          # GitHub Actions CI running pytest on push/PR
├── tests/
│   └── test_port_scanner.py   # Offline unit tests with mocked nmap.PortScanner
├── port_scanner.py            # Main modular CLI auditor
├── rules.json                 # External service-version watchlist
├── requirements.txt           # Pinned Python dependencies
├── .gitignore                 # Excludes .venv/, caches, and generated reports
└── README.md
```

---

## Prerequisites

1. **Python 3.10+**
2. **OS `nmap` binary** installed and available on your system `PATH`
   - `python-nmap` is a Python wrapper around the native `nmap` executable—it invokes `nmap` as a subprocess and parses its XML output, so the OS binary must be installed separately.
   - Verify with `nmap --version`.

---

## Installation & Setup

### Windows (PowerShell)

```powershell
# 1. Install prerequisites (if not already installed)
winget install Python.Python.3.12
winget install Insecure.Nmap

# 2. Clone the repository and enter the directory
git clone https://github.com/<your-username>/network-service-auditor.git
cd network-service-auditor

# 3. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 4. Install pinned dependencies
pip install -r requirements.txt
```

### Linux / macOS (Bash)

```bash
# 1. Install nmap (Ubuntu/Debian or macOS via Homebrew)
sudo apt update && sudo apt install -y nmap
# macOS: brew install nmap

# 2. Clone the repository and enter the directory
git clone https://github.com/<your-username>/network-service-auditor.git
cd network-service-auditor

# 3. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 4. Install pinned dependencies
pip install -r requirements.txt
```

---

## CLI Usage

### Arguments

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--target` | *(mutually exclusive)* | Single IP address or hostname to audit (e.g., `127.0.0.1`, `localhost`). |
| `--targets-file` | *(mutually exclusive)* | Path to a newline-separated file of targets (`#` comments and blank lines ignored). |
| `--ports` | `1-1024` | TCP ports: single (`22`), range (`22-80`), list (`22,80,443`), or mixed (`22,80,8000-8080`). |
| `--rules` | `rules.json` | Path to the JSON service watchlist file. |
| `--format` | `txt` | Report output format: `txt`, `json`, or `csv`. |
| `--output` | `None` | Omit for terminal only; pass `--output` alone for a timestamped file (`audit_report_YYYYMMDD_HHMMSS.<ext>`); or pass an explicit path (`--output reports/lab.json`). |

### Examples

```bash
# Audit local loopback across common service ports (terminal output)
python port_scanner.py --target 127.0.0.1 --ports 22,80,443,445

# Audit a host and save a timestamped JSON report
python port_scanner.py --target localhost --ports 1-1024 --format json --output

# Audit multiple authorized lab hosts from a file and save a CSV report
python port_scanner.py --targets-file lab_targets.txt --ports 21,22,80,445,3389 --format csv --output reports/lab_audit.csv
```

---

## Customizing `rules.json`

Watchlist signatures live outside the Python code in `rules.json`, allowing new checks to be added without modifying `port_scanner.py`. Each rule matches a case-insensitive regular expression against Nmap's space-separated `<service> <product> <version>` banner (for example, `http Apache httpd 2.2.22` or `microsoft-ds`):

```json
{
  "rules": [
    {
      "id": "SSH-001",
      "name": "Outdated OpenSSH Version",
      "pattern": "\\bOpenSSH\\s+[1-7]\\.",
      "severity": "HIGH",
      "remediation": "Upgrade OpenSSH to a currently supported 9.x release and disable legacy SSH algorithms and ciphers."
    }
  ]
}
```

Valid severity values are `HIGH`, `MEDIUM`, and `LOW`. Invalid JSON, missing fields, unknown severities, or malformed regexes are validated on startup before scanning begins.

---

## Sample Output

Running `python port_scanner.py --target 127.0.0.1 --ports 22,80,443,445 --format txt` against a local Windows workstation:

```text
========================================================================
NETWORK SERVICE AUDIT REPORT
========================================================================
Generated : 2026-12-23T00:26:19-05:00
Targets   : 127.0.0.1
Ports     : 22,80,443,445
------------------------------------------------------------------------

Host: 127.0.0.1 [UP]
  Port 445/tcp | open | service=microsoft-ds | product=n/a | version=n/a
    [MEDIUM] SMB-001 - Exposed SMB Service (Port 445)
      Remediation: Restrict SMB (TCP/445) to trusted internal VLANs via firewalls, disable SMBv1, and enforce SMB signing.

------------------------------------------------------------------------
AUDIT SUMMARY
------------------------------------------------------------------------
Total hosts scanned    : 1
Total open TCP ports   : 1
Total flagged services : 1
========================================================================
```

Running the same audit with `--format json`:

```json
{
  "audit_header": {
    "generated_at": "2026-12-23T00:26:27-05:00",
    "targets_requested": [
      "127.0.0.1"
    ],
    "ports": "22,80,443,445"
  },
  "hosts": [
    {
      "target": "127.0.0.1",
      "resolved_ip": "127.0.0.1",
      "status": "up",
      "error_message": null,
      "open_services": [
        {
          "port": 445,
          "protocol": "tcp",
          "state": "open",
          "service": "microsoft-ds",
          "product": "",
          "version": "",
          "banner": "microsoft-ds",
          "flagged": true,
          "highest_severity": "MEDIUM",
          "matched_rules": [
            {
              "id": "SMB-001",
              "name": "Exposed SMB Service (Port 445)",
              "severity": "MEDIUM",
              "remediation": "Restrict SMB (TCP/445) to trusted internal VLANs via firewalls, disable SMBv1, and enforce SMB signing."
            }
          ]
        }
      ]
    }
  ],
  "summary": {
    "total_hosts_scanned": 1,
    "total_open_tcp_ports": 1,
    "total_flagged_services": 1
  }
}
```

---

## Running Tests

All unit tests mock `nmap.PortScanner` so the suite runs cleanly offline without requiring the OS `nmap` binary or sending any network traffic:

```bash
pytest -v
```

GitHub Actions automatically runs `pytest -v` on Python 3.12 on every push and pull request (see `.github/workflows/tests.yml`).
