import json
import os

class IPCache:
    def __init__(self, cache_file: str = "cache.json"):
        self.cache_file = cache_file
        self.cache = self._load_cache()
        
    def _load_cache(self) -> dict:
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, 'r') as f:
                    return json.load(f)
            except json.JSONDecodeError:
                return {}
        return {}
        
    def _save_cache(self):
        with open(self.cache_file, 'w') as f:
            json.dump(self.cache, f, indent=4)
            
    def get(self, ip: str) -> dict:
        return self.cache.get(ip)
        
    def set(self, ip: str, data: dict):
        self.cache[ip] = data
        self._save_cache()
        
    def __contains__(self, ip: str):
        return ip in self.cache
