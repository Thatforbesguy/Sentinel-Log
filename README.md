# 🛡️ SentinelLog

**Automated Threat Intelligence & Security Log Parser**

SentinelLog ingests raw server log files (Apache, Nginx, syslog, auth.log, etc.), extracts every IP address, queries them against the [AbuseIPDB](https://www.abuseipdb.com/) threat intelligence API, and generates a clean, actionable CSV report for incident responders.

Feed it any log file. It fishes out the bad guys.

---

## How It Works

```
Raw Log File → Extract IPs → Filter Private IPs → Query AbuseIPDB → Generate Threat Report
```

1. **Parse** — Reads any log file line-by-line and extracts all IPv4 addresses using regex.
2. **Filter** — Automatically removes internal/private IPs (10.x.x.x, 192.168.x.x, etc.) so you don't waste API quota.
3. **Enrich** — Queries each public IP against AbuseIPDB's global threat database to get abuse scores, country data, usage type, and last reported date.
4. **Cache** — Stores API responses locally in `cache.json` so repeated runs never burn extra API quota on the same IPs.
5. **Report** — Classifies IPs into risk tiers (HIGH / MEDIUM / LOW) and generates:
   - `threat_report.csv` — Only the dangerous IPs. This is the file you care about.
   - `full_coverage.csv` — Every enriched IP, including safe ones.
   - `dropped_ips.log` — IPs that scored too low to be a threat.

---

## Before & After

**Before (Raw Log Data):**
```
218.92.0.56 - - [07/Mar/2024:16:06:12 -0800] "GET /manager/html HTTP/1.1" 404 301
66.249.73.135 - - [07/Mar/2024:16:07:01 -0800] "GET /robots.txt HTTP/1.1" 200 68
185.220.101.34 - - [07/Mar/2024:16:08:42 -0800] "POST /xmlrpc.php HTTP/1.1" 404 301
```

**After (`threat_report.csv`):**

| IP Address | Hit Count | Abuse Score | Risk Tier | Country | Usage Type | Recommended Action |
|---|---|---|---|---|---|---|
| 185.220.101.34 | 10 | 94 | HIGH | DE | Commercial | Block at edge firewall and investigate immediately. |
| 80.82.77.139 | 8 | 100 | HIGH | NL | Data Center | Block at edge firewall and investigate immediately. |

---

## Installation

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

## Configuration

1. Copy the example environment file:
   ```bash
   cp .env.example .env
   ```

2. Get a free API key from [AbuseIPDB](https://www.abuseipdb.com/) (1,000 checks/day on the free tier).

3. Paste your key into the `.env` file:
   ```
   ABUSEIPDB_API_KEY=your_key_here
   ```

## Usage

**Dry run** (parse log and extract IPs without making API calls):
```bash
python src/sentinel_log.py --file tests/sample.log --dry-run
```

**Live scan** with a quota limit:
```bash
python src/sentinel_log.py --file path/to/your_access.log --limit 100
```

**Custom risk thresholds:**
```bash
python src/sentinel_log.py --file access.log --limit 100 --high-threshold 75 --medium-threshold 25
```

### CLI Options

| Flag | Description | Default |
|---|---|---|
| `--file`, `-f` | Path to the log file to analyse | *(required)* |
| `--limit` | Max number of AbuseIPDB API calls | Unlimited |
| `--sample` | Only process the first N lines of the log | All lines |
| `--high-threshold` | Abuse score (0–100) to flag as HIGH risk | 75 |
| `--medium-threshold` | Abuse score (0–100) to flag as MEDIUM risk | 25 |
| `--dry-run` | Parse and extract IPs only, skip API calls | Off |

## Where to Get Log Files

Since this tool works on **any** log file containing IP addresses, here are some sources:

- **Your own server** — Point it at `/var/log/apache2/access.log`, `/var/log/auth.log`, or any web server / firewall log.
- **SecRepo.com** — [secrepo.com](https://www.secrepo.com/) hosts public security datasets including real auth logs, web logs, and honeypot data.
- **SANS DShield** — [isc.sans.edu](https://isc.sans.edu/) publishes daily reports of the most active attacking IPs on the internet.

> **Tip:** For best results, use recent log files. AbuseIPDB scores reflect *current* threat activity, so IPs from old logs may have scores of 0 even if they were malicious years ago.

## Project Structure

```
sentinel-log/
├── src/
│   ├── sentinel_log.py   # Main entry point — orchestrates the pipeline
│   ├── parser.py          # Extracts IPv4 addresses and filters private IPs
│   ├── api_client.py      # AbuseIPDB API client with rate limiting & backoff
│   ├── cache.py           # Local JSON cache to avoid duplicate API calls
│   └── reporter.py        # Generates CSV reports and classifies risk tiers
├── tests/
│   ├── sample.log         # Small sample log for testing
│   └── test_parser.py     # Unit tests for the parser module
├── .env.example            # Template for API key configuration
├── requirements.txt        # Python dependencies
└── README.md
```

## CompTIA Security+ Alignment

This project directly applies to **CompTIA Security+ Domain 4: Operations and Incident Response**:

- **Log Analysis** — Processing raw unstructured log data to identify indicators of compromise (IoCs).
- **Threat Intelligence Integration** — Automating enrichment through third-party threat feeds (AbuseIPDB).
- **Incident Mitigation** — Classifying threats into risk tiers and suggesting concrete remediation actions.

## Known Limitations

- Targets **IPv4 only**. IPv6 addresses in log files will be ignored.
- AbuseIPDB free tier is limited to **1,000 checks per day**. Use the `--limit` flag to manage your quota.
- AbuseIPDB scores reflect current activity. Historical logs may produce low scores if the attackers are no longer active.

## License

MIT
