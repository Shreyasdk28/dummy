from langchain.agents import tool
from langchain_experimental.llm_math.base import LLMMathChain
from utils.cpe_matcher import fuzzy_cpe_match

class LogTools:
    @tool
    def analyze_logs(logs: str):
        """Extract software changes from system logs"""
        # NLP-based analysis would go here
        return {
            "new_software": ["nginx:1.25.3"],
            "config_changes": ["/etc/nginx/nginx.conf modified"]
        }

    @tool
    def match_cves(software: list):
        """Fuzzy match software against CPEs"""
        return fuzzy_cpe_match(software)