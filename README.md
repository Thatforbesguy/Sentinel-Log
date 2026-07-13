# SentinelLog

**SentinelLog** is an Automated Threat Intelligence & Security Log Parser built in Python. It ingests raw server log files, extracts IP addresses connecting to the server, queries them against the AbuseIPDB API for threat enrichment, and generates a clean, actionable CSV report for incident responders.

This project was built from the ground up as a solo development effort to demonstrate practical skills in security analytics and Python programming. 

## CompTIA Security+ Domain 4 Alignment
This project directly applies to **CompTIA Security+ Domain 4: Operations and Incident Response**. Specifically, it demonstrates:
- **Log Analysis**: Processing raw unstructured log data to identify indicators of compromise (IoCs).
- **Threat Intelligence Integration**: Automating enrichment through third-party threat feeds (AbuseIPDB).
- **Incident Mitigation**: Classifying threats into risk tiers and suggesting concrete remediation steps (e.g., blocking at the edge firewall).

## Before & After

**Before (Raw Log Data):**
```text
1.1.1.1 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.0" 200 2326
142.250.190.46 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.0" 200 2326
8.8.8.8 - - [10/Oct/2000:13:55:37 -0700] "POST /login HTTP/1.0" 401 1234
10.0.0.5 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.0" 200 2326
```

**After (Generated `threat_report.csv`):**
| IP Address | Hit Count | Abuse Score | Risk Tier | Country | Usage Type | Recommended Action |
|---|---|---|---|---|---|---|
| 8.8.8.8 | 2 | 100 | HIGH | US | Data Center/Web Hosting | Block at edge firewall and investigate internal connections immediately. |

*(Note: Internal network IPs like `10.0.0.5` are automatically filtered out before the API check to save quota.)*

## Features
- **Smart Extraction:** Uses strict regex to extract only valid IPv4 addresses and relies on Python's `ipaddress` module to accurately filter out RFC1918 private network ranges.
- **Resilient API Client:** Includes exponential backoff for transient network errors, rate-limit awareness (HTTP 429), and a hard `--limit` flag to prevent quota exhaustion.
- **Local Caching:** IP responses are saved locally to a `cache.json` file. Repeated runs on the same IPs will not burn additional API quota.
- **Actionable Reporting:** IP addresses are binned into customizable `HIGH` and `MEDIUM` risk tiers, generating a CSV ready for a SIEM or direct firewall action.

## Installation & Usage

### 1. Setup
```bash
git clone https://github.com/Thatforbesguy/Sentinel-Log.git
cd Sentinel-Log
python -m venv venv
# Windows
.\venv\Scripts\activate
# macOS/Linux
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Configuration
Copy `.env.example` to `.env` and insert your [AbuseIPDB](https://www.abuseipdb.com/) API key:
```bash
cp .env.example .env
```

### 3. Running the Tool
Run a dry-run (no API quota used) on the provided sample log:
```bash
python src/sentinel_log.py --file tests/sample.log --dry-run
```

Run a live enrichment with a quota limit of 50 IPs:
```bash
python src/sentinel_log.py --file path/to/your_access.log --limit 50
```

### Known Limitations
- The current regex engine targets **IPv4** only. IPv6 addresses in log files will be ignored.
- IP addresses embedded directly within complex strings without boundary separation might occasionally be missed, although standard Apache/Nginx/Syslog formats are fully supported.
