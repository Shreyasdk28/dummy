# utils/cve_cache.py
from functools import lru_cache
from utils.json_loader import CVEJsonLoader

class CVECache:
    def __init__(self, cve_path: str):
        self.loader = CVEJsonLoader(cve_path)

    @lru_cache(maxsize=1000)
    def get_cve(self, cve_id: str) -> CVE:
        """Cache individual CVE lookups"""
        for cve in self.loader.stream_cves():
            if cve.cve_id == cve_id:
                return cve
        return None