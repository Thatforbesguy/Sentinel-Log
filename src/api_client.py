import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/check"

class RateLimitExhaustedException(Exception):
    pass

class AbuseIPDBClient:
    def __init__(self, api_key: str = None):
        self.api_key = api_key or os.environ.get("ABUSEIPDB_API_KEY")
        if not self.api_key:
            raise ValueError("ABUSEIPDB_API_KEY is not set in the environment or passed directly.")
            
        self.headers = {
            'Accept': 'application/json',
            'Key': self.api_key
        }

    def check_ip(self, ip: str, max_retries: int = 3) -> dict:
        """
        Queries AbuseIPDB for a given IP.
        Handles transient network errors with retries.
        Raises RateLimitExhaustedException on 429 errors.
        """
        querystring = {
            'ipAddress': ip,
            'maxAgeInDays': '90'
        }
        
        for attempt in range(max_retries):
            try:
                response = requests.get(ABUSEIPDB_API_URL, headers=self.headers, params=querystring, timeout=10)
                
                if response.status_code == 200:
                    return response.json().get('data', {})
                elif response.status_code == 429:
                    raise RateLimitExhaustedException("AbuseIPDB daily API quota exhausted.")
                else:
                    response.raise_for_status()
                    
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)  # Exponential backoff
                    continue
                else:
                    print(f"[!] Network error checking IP {ip}: {e}")
                    return None
            except requests.exceptions.HTTPError as e:
                print(f"[!] HTTP error for IP {ip}: {e}")
                return None
        
        return None
