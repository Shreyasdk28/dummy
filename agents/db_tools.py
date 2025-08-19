from langchain.agents import tool
from typing import List, Dict, Any
import json
from pathlib import Path

class DBTools:
    def __init__(self, cve_json_path: str = "data/cve_sample"):
        self.cve_json_path = Path(cve_json_path)
        self.cve_cache = {}
    
    @tool
    def query_cves(self, cpe_list: List[str]) -> List[Dict[str, Any]]:
        """
        Query CVEs that match any of the provided CPEs.
        
        Args:
            cpe_list: List of CPEs to search for vulnerabilities
            
        Returns:
            List of matching CVEs with their details
        """
        results = []
        
        # Search through all JSON files in the CVE directory
        for json_file in self.cve_json_path.glob('**/*.json'):
            try:
                with open(json_file, 'r', encoding='utf-8') as f:
                    cve_data = json.load(f)
                    
                    # Check if any of the CPEs in the CVE match our search CPEs
                    if self._matches_any_cpe(cve_data, cpe_list):
                        results.append({
                            'cve_id': cve_data.get('cveMetadata', {}).get('cveId', 'UNKNOWN'),
                            'description': self._get_description(cve_data),
                            'severity': self._get_severity(cve_data),
                            'affected_products': self._get_affected_products(cve_data)
                        })
                        
                        # Cache the CVE data for future reference
                        cve_id = cve_data.get('cveMetadata', {}).get('cveId')
                        if cve_id:
                            self.cve_cache[cve_id] = cve_data
                            
            except (json.JSONDecodeError, KeyError) as e:
                continue
                
        return results
    
    def _matches_any_cpe(self, cve_data: Dict, cpe_list: List[str]) -> bool:
        """Check if any CPE in the CVE matches any of the search CPEs"""
        containers = cve_data.get('containers', {})
        cna = containers.get('cna', {})
        
        # Get all CPEs from affected products
        affected = cna.get('affected', [])
        for item in affected:
            cpes = item.get('cpes', [])
            for cpe in cpes:
                if any(self._cpe_matches(cpe, search_cpe) for search_cpe in cpe_list):
                    return True
        return False
    
    def _cpe_matches(self, cpe: str, search_cpe: str) -> bool:
        """Check if a CPE matches a search pattern (supports wildcards)"""
        # Simple wildcard matching - can be enhanced as needed
        if '*' in search_cpe:
            # Convert wildcard to regex
            pattern = search_cpe.replace('.', r'\.').replace('*', '.*')
            import re
            return bool(re.match(f'^{pattern}$', cpe))
        return cpe == search_cpe
    
    def _get_description(self, cve_data: Dict) -> str:
        """Extract description from CVE data"""
        containers = cve_data.get('containers', {})
        cna = containers.get('cna', {})
        descriptions = cna.get('descriptions', [])
        if descriptions:
            return descriptions[0].get('value', 'No description available')
        return 'No description available'
    
    def _get_severity(self, cve_data: Dict) -> str:
        """Extract severity from CVE data"""
        containers = cve_data.get('containers', {})
        cna = containers.get('cna', {})
        metrics = cna.get('metrics', [])
        if metrics:
            # Try to get CVSS v3.1 first, then fall back to other versions
            for metric in metrics:
                if 'cvssV3_1' in metric:
                    return metric['cvssV3_1'].get('baseSeverity', 'UNKNOWN')
                elif 'cvssV3_0' in metric:
                    return metric['cvssV3_0'].get('baseSeverity', 'UNKNOWN')
        return 'UNKNOWN'
    
    def _get_affected_products(self, cve_data: Dict) -> List[str]:
        """Extract list of affected products from CVE data"""
        containers = cve_data.get('containers', {})
        cna = containers.get('cna', {})
        affected = cna.get('affected', [])
        
        products = set()
        for item in affected:
            vendor = item.get('vendor', 'unknown')
            product = item.get('product', 'unknown')
            version = item.get('version', 'unknown')
            products.add(f"{vendor}:{product}:{version}")
            
        return list(products)
