# SentinelLog — Revised Phase Plan
### Automated Threat Intelligence & Security Log Parser

**Core Purpose:** Ingest raw server log files, extract connection footprints via regex, enrich them with live threat intelligence (AbuseIPDB), score risk, and output a structured incident report — with resumability, rate-limit awareness, and demo-ready polish baked in from the start rather than bolted on at the end.

**Stack:** Python 3.x · `re` · `json` · `csv` · `argparse` · `requests`/`httpx` · AbuseIPDB API

---

## Phase 1: Ingestion & Regex Engine

**Goal:** Reliably extract and count unique IPs from arbitrarily large log files.

- [ ] `argparse` CLI accepting `--file`, with a `--sample N` flag to process only the first N lines (for fast demos/testing without burning API quota)
- [ ] Memory-efficient line-by-line streaming via `with open()`
- [ ] Strict IPv4 regex that validates octets are 0–255 (not just 1–3 digits), to avoid false positives like `999.999.999.999`
- [ ] Use `collections.Counter` instead of `set()` — preserves both uniqueness *and* hit frequency per IP (repeated connection attempts are a signal in themselves)
- [ ] Filter out all three RFC1918 private ranges: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- [ ] Build a small synthetic `tests/sample.log` with known IPs (public, private, malformed) and a few `assert` checks to validate the regex/dedup logic independent of the live API

**Analyst tasks:** source realistic log samples (SecRepo, Loghub); confirm private-range list is complete; help design synthetic test log.

---

## Phase 2: Live Threat Intelligence Enrichment

**Goal:** Enrich each unique IP with AbuseIPDB data, without blowing the daily quota or losing progress on failure.

- [ ] AbuseIPDB API client — GET to `/api/v2/check`, key passed via request header
- [ ] **API key security first:** load key from `.env` via `python-dotenv`, add `.gitignore` entry before first commit — not after
- [ ] Request budget/throttle logic: free tier caps at 1,000 checks/day, so add a running counter and a `--limit` flag to cap checks per run
- [ ] Local response cache (simple JSON or SQLite, keyed by IP) so re-running on the same log doesn't re-spend quota on already-checked IPs
- [ ] Checkpoint/resume: write results incrementally as each IP is processed, so a crash or rate-limit cutoff at IP 800/1000 doesn't lose the first 799
- [ ] Error handling for rate limits, timeouts, and bad connections — distinct handling for "quota exhausted" (stop gracefully) vs. "transient network error" (retry)

**Analyst tasks:** review AbuseIPDB JSON schema; identify key fields (`abuseConfidenceScore`, `countryCode`, `domain`, `usageType`, last reported date).

---

## Phase 3: Scoring Logic & Report Generation

**Goal:** Turn enriched data into a report an incident responder can act on immediately.

- [ ] Configurable risk thresholds via CLI flags (`--high-threshold 75`, `--medium-threshold 25`) instead of hardcoded values
- [ ] Don't silently drop low-score IPs — log them separately (e.g. `dropped_ips.log`) so nothing disappears without a trace, even if they're excluded from the main report
- [ ] `threat_report.csv` columns: IP, hit count, abuse score, risk tier, country, ISP/usage type, last reported date, **recommended action** (the action column is what makes this read as a response tool, not a data dump)
- [ ] Also emit a secondary "full coverage" CSV of *all* checked IPs (not just flagged ones), so the report demonstrates completeness

**Analyst tasks:** finalize column layout and recommended-action wording per risk tier.

---

## Phase 4: Production Polish & Portfolio Presentation

**Goal:** Make it look and behave like a commercial-grade CLI tool, and make the README do real explanatory work.

- [ ] Status markers (`[+]`, `[!]`, `[-]`) and a live progress indicator for long runs
- [ ] `--sample`/`--dry-run` mode (built in Phase 1) doubles as the live-demo path for interviews
- [ ] GitHub repo layout: `src/`, `tests/`, `.env.example`, `.gitignore`, `README.md`
- [ ] README: maps the tool to CompTIA Security+ Domain 4, includes a before/after (raw log → clean CSV) visual, documents known regex limitations, and explicitly notes the solo dev/analyst framing so it doesn't read as implying a team

**Analyst tasks:** write the README narrative and CompTIA mapping; design before/after visual.

---

## Additions vs. original plan
1. Rate-limit budgeting and checkpoint/resume logic (Phase 2) — prevents silent data loss on large logs.
2. `.env` key handling called out explicitly, before first commit.
3. Response caching to avoid wasting quota on repeat runs.
4. Hit-count tracking (`Counter` vs `set`) — frequency is itself a threat signal.
5. Configurable thresholds instead of hardcoded values.
6. Dropped-IP logging instead of silent discard.
7. `tests/sample.log` + basic assertions for regex/dedup validation without live API calls.
8. `--sample`/`--dry-run` flag for fast iteration and live demos.
