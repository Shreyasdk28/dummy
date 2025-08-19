import json
from pathlib import Path
from typing import List, Dict, Generator
from langchain.agents import tool
from pydantic import BaseModel
import re

# Pydantic model for CVE data validation
class CVE(BaseModel):
    cve_id: str
    description: str
    cvss_score: float
    affected_products: List[str]
    cpe_matches: List[str]
    vector_string: str
    published_date: str

class CVEJsonProcessor:
    """Processes nested JSON CVE files in memory-efficient way"""
    
    def __init__(self, cve_json_path: str):
        self.base_path = Path(cve_json_path)
        
    def stream_cves(self) -> Generator[CVE, None, None]:
        """Lazy-load CVEs from nested JSON directories"""
        for json_file in self.base_path.glob('**/*.json'):
            try:
                with open(json_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    yield self._parse_cve(data)
            except (json.JSONDecodeError, KeyError) as e:
                continue

    def _parse_cve(self, data: Dict) -> CVE:
        """Parse your specific CVE JSON schema"""
        metadata = data['cveMetadata']
        cna = data['containers']['cna']
        
        # Handle ADP container if exists
        adp = data['containers'].get('adp', [{}])[0]
        metrics = adp.get('metrics', [{}])[0].get('cvssV3_1', {})
        
        return CVE(
            cve_id=metadata['cveId'],
            description=cna['descriptions'][0]['value'],
            cvss_score=metrics.get('baseScore', 0.0),
            affected_products=self._get_affected_products(adp),
            cpe_matches=self._get_cpe_matches(adp),
            vector_string=metrics.get('vectorString', 'N/A'),
            published_date=metadata.get('datePublished', '')
        )

    def _get_affected_products(self, adp: Dict) -> List[str]:
        """Extract vendor:product pairs"""
        products = []
        for affected in adp.get('affected', []):
            vendor = affected.get('vendor', 'unknown')
            product = affected.get('product', 'unknown')
            products.append(f"{vendor}:{product}")
        return products

    def _get_cpe_matches(self, adp: Dict) -> List[str]:
        """Extract all CPE matches including version ranges"""
        cpes = []
        for affected in adp.get('affected', []):
            for cpe in affected.get('cpes', []):
                # Handle version ranges like "versions:[{version: "1.0", lessThan: "1.5"}]"
                if 'versions' in affected:
                    for ver in affected['versions']:
                        if ver.get('status') == 'affected':
                            version_str = f"{ver.get('version', '*')}-{ver.get('lessThan', '*')}"
                            cpes.append(f"{cpe}:{version_str}")
                else:
                    cpes.append(cpe)
        return cpes

class CVEDatabaseAgent:
    """LangChain agent tools for CVE analysis"""
    
    def __init__(self, cve_json_path: str):
        self.processor = CVEJsonProcessor(cve_json_path)
        # Cache for frequently accessed CVEs
        self.cve_cache = {}
        
    @tool
    def get_cve_by_id(self, cve_id: str) -> Dict:
        """Fetch specific CVE by its ID (e.g., CVE-2020-8006)"""
        if cve_id in self.cve_cache:
            return self.cve_cache[cve_id]
            
        for cve in self.processor.stream_cves():
            if cve.cve_id == cve_id:
                self.cve_cache[cve_id] = cve.dict()
                return self.cve_cache[cve_id]
        return {"error": "CVE not found"}

    @tool
    def search_by_cpe(self, cpe_list: List[str]) -> List[Dict]:
        """
        Search CVEs matching any of the provided CPEs
        Supports wildcards and version ranges
        """
        results = []
        for cve in self.processor.stream_cves():
            if self._matches_any_cpe(cve.cpe_matches, cpe_list):
                results.append(cve.dict())
                if len(results) >= 1000:  # Safety limit
                    break
        return sorted(results, key=lambda x: x['cvss_score'], reverse=True)

    def _matches_any_cpe(self, target_cpes: List[str], search_cpes: List[str]) -> bool:
        """Check if any search CPE matches target CPEs with version range support"""
        for search_cpe in search_cpes:
            search_parts = search_cpe.split(':')
            
            for target_cpe in target_cpes:
                target_parts = target_cpe.split(':')
                
                # Handle version ranges (e.g., "cpe:2.3:a:nginx:nginx:1.0-1.5")
                if '-' in target_parts[-1]:
                    ver_range = target_parts[-1].split('-')
                    target_parts[-1] = '*'
                    modified_target = ':'.join(target_parts)
                    
                    if self._cpe_parts_match(search_parts, modified_target.split(':')):
                        search_ver = search_parts[-1]
                        if self._version_in_range(search_ver, ver_range):
                            return True
                # Standard CPE match
                elif self._cpe_parts_match(search_parts, target_parts):
                    return True
        return False

    def _cpe_parts_match(self, parts1: List[str], parts2: List[str]) -> bool:
        """Match CPE components with wildcard support"""
        for p1, p2 in zip(parts1, parts2):
            if p1 != '*' and p2 != '*' and p1.lower() != p2.lower():
                return False
        return True

    def _version_in_range(self, version: str, ver_range: List[str]) -> bool:
        """Check if version falls within range (simplified)"""
        try:
            current = [int(x) for x in version.split('.')]
            low = [int(x) if x != '*' else 0 for x in ver_range[0].split('.')]
            high = [int(x) if x != '*' else 999 for x in ver_range[1].split('.')]
            
            return (current >= low) and (current <= high)
        except:
            return False

    @tool
    def get_cves_by_cvss(self, min_score: float = 7.0) -> List[Dict]:
        """Retrieve CVEs with CVSS score >= threshold"""
        return [
            cve.dict() for cve in self.processor.stream_cves()
            if cve.cvss_score >= min_score
        ][:1000]  # Limit results

    @tool
    def analyze_attack_vector(self, vector_string: str) -> Dict:
        """Parse CVSS vector string into components"""
        metrics = {
            'AV': 'Attack Vector',
            'AC': 'Attack Complexity',
            'PR': 'Privileges Required',
            'UI': 'User Interaction',
            'S': 'Scope',
            'C': 'Confidentiality',
            'I': 'Integrity',
            'A': 'Availability'
        }
        
        return {
            metrics.get(k, k): v 
            for k, v in [part.split(':') 
            for part in vector_string.split('/')[1:]]
        }