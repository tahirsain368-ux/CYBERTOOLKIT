# TAHIR-SAIN0

**Tagline:** *Explore. Investigate. Analyze. Secure.*

Modular Python cybersecurity, OSINT, digital forensics, and defensive auditing toolkit designed for Kali Linux and standard Python 3 environments.

## Installation (Kali Linux)

```bash
unzip tahir-sain0.zip
cd tahir-sain0
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Optional environment variables for external threat-intelligence / OSINT APIs:

```bash
export IPINFO_TOKEN="your_token"
export HIBP_API_KEY="your_key"
export ABUSEIPDB_API_KEY="your_key"
export VIRUSTOTAL_API_KEY="your_key"
```

## Usage

```bash
python3 main.py           # Launch interactive Rich terminal dashboard
python3 main.py --doctor  # Run automated environment & dependency diagnostics
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
# or with pytest on Kali:
pytest -v
```

## Safety & Scope Notice

- **Website Security Audit (Module 07)** performs passive HTTP header, TLS certificate, CORS, and `security.txt` checks only. Active SQLi/XSS payload injection and live credential brute-forcing are intentionally excluded.
- **Network Device Discovery (Module 05)** and **Mobile Device Audit (Module 06)** require explicit user authorization flags for active port checks or package listing.
- **Digital Forensics (Module 10)** operates strictly read-only on evidence files.
