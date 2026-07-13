import argparse
import sys
from collections import Counter

from parser import extract_ips, is_public_ip
from cache import IPCache
from api_client import AbuseIPDBClient, RateLimitExhaustedException

def process_log_file(filepath: str, sample_size: int = None) -> Counter:
    """
    Reads a log file line by line, extracts IPv4 addresses, filters for public IPs,
    and returns a Counter of hit frequencies.
    """
    ip_counter = Counter()
    
    try:
        with open(filepath, 'r') as f:
            for i, line in enumerate(f):
                if sample_size and i >= sample_size:
                    break
                
                # Extract all IPs in the line
                ips = extract_ips(line)
                for ip in ips:
                    if is_public_ip(ip):
                        ip_counter[ip] += 1
                        
    except FileNotFoundError:
        print(f"Error: Log file '{filepath}' not found.")
        sys.exit(1)
        
    return ip_counter

def enrich_ips(ip_counter: Counter, limit: int = None):
    """
    Enriches IPs using AbuseIPDB and a local cache.
    """
    try:
        client = AbuseIPDBClient()
    except ValueError as e:
        print(f"[!] Configuration Error: {e}")
        print("[!] Please create a .env file with ABUSEIPDB_API_KEY=your_key")
        sys.exit(1)
        
    cache = IPCache()
    enriched_data = []
    
    checks_performed = 0
    
    print(f"[*] Starting enrichment for {len(ip_counter)} unique IPs...")
    
    for ip, count in ip_counter.most_common():
        if limit and checks_performed >= limit:
            print(f"[*] API check limit of {limit} reached. Stopping enrichment.")
            break
            
        if ip in cache:
            # Cache hit
            data = cache.get(ip)
            data['_hit_count'] = count
            enriched_data.append(data)
        else:
            # Cache miss, need to call API
            try:
                data = client.check_ip(ip)
                checks_performed += 1
                if data:
                    cache.set(ip, data)
                    data['_hit_count'] = count
                    enriched_data.append(data)
            except RateLimitExhaustedException as e:
                print(f"[!] {e}")
                print(f"[*] Stopping enrichment. Progress has been saved to cache.")
                break
                
    print(f"[+] Enrichment complete. {checks_performed} API calls made.")
    return enriched_data

from reporter import generate_reports

def main():
    parser = argparse.ArgumentParser(description="SentinelLog - Automated Threat Intelligence & Security Log Parser")
    parser.add_argument("--file", "-f", required=True, help="Path to the raw server log file")
    parser.add_argument("--sample", type=int, help="Process only the first N lines (for fast testing)")
    parser.add_argument("--limit", type=int, help="Limit the number of AbuseIPDB API checks to avoid quota exhaustion")
    parser.add_argument("--high-threshold", type=int, default=75, help="Abuse score threshold (0-100) to classify an IP as HIGH risk")
    parser.add_argument("--medium-threshold", type=int, default=25, help="Abuse score threshold (0-100) to classify an IP as MEDIUM risk")
    parser.add_argument("--dry-run", action="store_true", help="Parse the log and extract IPs without making any API calls")
    
    args = parser.parse_args()
    
    print(f"[*] Processing log file: {args.file}")
    if args.sample:
        print(f"[*] Limiting to first {args.sample} lines")
        
    ip_counter = process_log_file(args.file, args.sample)
    
    print(f"[+] Found {len(ip_counter)} unique public IP addresses.")
    
    if args.dry_run:
        print("[*] --dry-run enabled. Skipping API enrichment.")
        print("[*] Top 5 IPs by hit count:")
        for ip, count in ip_counter.most_common(5):
            print(f"    - {ip}: {count} hits")
        sys.exit(0)
    
    if len(ip_counter) > 0:
        enriched_data = enrich_ips(ip_counter, args.limit)
        print(f"[+] Successfully enriched {len(enriched_data)} IPs.")
        
        print("[*] Generating reports...")
        threat_count, dropped_count = generate_reports(enriched_data, args.high_threshold, args.medium_threshold)
        
        print(f"[+] Done! Generated threat_report.csv ({threat_count} flagged IPs) and full_coverage.csv")
        print(f"[+] Logged {dropped_count} low-risk IPs to dropped_ips.log")

if __name__ == "__main__":
    main()
