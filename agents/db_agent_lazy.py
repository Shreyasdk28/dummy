# agents/db_agent_lazy.py
from langchain.agents import tool
from utils.json_loader import CVEJsonLoader
from typing import List

class LazyCVEAnalyzer:
    def __init__(self, cve_path: str):
        self.loader = CVEJsonLoader(cve_path)

    @tool
    def find_by_cpe(self, cpe_list: List[str]):
        """Stream through JSON files without loading all into memory"""
        results = []
        for cve in self.loader.stream_cves():
            if any(
                any(self._cpe_match(input_cpe, target_cpe)
                for target_cpe in cve.cpe_matches)
                for input_cpe in cpe_list
            ):
                results.append(cve)
                if len(results) >= 1000:  # Safety limit
                    break
        return results