import csv

def determine_risk_tier(score: int, high_thresh: int, med_thresh: int) -> str:
    if score >= high_thresh:
        return "HIGH"
    elif score >= med_thresh:
        return "MEDIUM"
    return "LOW"

def get_recommended_action(tier: str) -> str:
    if tier == "HIGH":
        return "Block at edge firewall and investigate internal connections immediately."
    elif tier == "MEDIUM":
        return "Monitor traffic closely and consider temporary rate-limiting."
    return "No immediate action required. Routine log review."

def generate_reports(enriched_data: list[dict], high_thresh: int = 75, med_thresh: int = 25):
    """
    Generates reports from the enriched AbuseIPDB data:
    1. threat_report.csv: High & Medium risk IPs only.
    2. full_coverage.csv: All processed IPs.
    3. dropped_ips.log: Low risk IPs that didn't make the threat report.
    """
    threat_ips = []
    dropped_ips = []
    
    # Process and score each IP
    for data in enriched_data:
        score = data.get('abuseConfidenceScore', 0)
        tier = determine_risk_tier(score, high_thresh, med_thresh)
        action = get_recommended_action(tier)
        
        row = {
            'IP Address': data.get('ipAddress'),
            'Hit Count': data.get('_hit_count', 0),
            'Abuse Score': score,
            'Risk Tier': tier,
            'Country': data.get('countryCode', 'N/A'),
            'Usage Type': data.get('usageType', 'Unknown'),
            'Last Reported': data.get('lastReportedAt', 'Never'),
            'Recommended Action': action
        }
        
        if tier in ("HIGH", "MEDIUM"):
            threat_ips.append(row)
        else:
            dropped_ips.append(row)
            
    # Write Threat Report (CSV)
    fieldnames = ['IP Address', 'Hit Count', 'Abuse Score', 'Risk Tier', 'Country', 'Usage Type', 'Last Reported', 'Recommended Action']
    
    if threat_ips:
        with open('threat_report.csv', 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(threat_ips)
            
    # Write Full Coverage (CSV)
    with open('full_coverage.csv', 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(threat_ips + dropped_ips)
        
    # Write Dropped IPs (Log)
    if dropped_ips:
        with open('dropped_ips.log', 'w', encoding='utf-8') as f:
            for item in dropped_ips:
                f.write(f"{item['IP Address']} - Score: {item['Abuse Score']} - Hits: {item['Hit Count']}\n")
                
    return len(threat_ips), len(dropped_ips)
