# utils/json_loader.py
import json
from pathlib import Path
from typing import Generator
from schemas.cve import CVE  # Your Pydantic model

class CVEJsonLoader:
    def __init__(self, base_path: str):
        self.base_path = Path(base_path)

    def stream_cves(self) -> Generator[CVE, None, None]:
        """Lazily load CVE JSONs from nested folders"""
        for json_file in self.base_path.glob("**/*.json"):
            with open(json_file) as f:
                try:
                    data = json.load(f)
                    yield self._parse_cve(data)
                except json.JSONDecodeError:
                    continue

    def _parse_cve(self, data: dict) -> CVE:
        """Parse CVE JSON safely with fallbacks."""
        cve_id = data.get("cveMetadata", {}).get("cveId", "UNKNOWN")
        descriptions = data.get("containers", {}).get("cna", {}).get("descriptions", [])
        description = descriptions[0].get("value", "No description available") if descriptions else "No description available"

        adp_list = data.get("containers", {}).get("adp", [])
        adp = adp_list[0] if adp_list else {}

        metrics = adp.get("metrics", [])
        cvss_v3 = metrics[0].get("cvssV3_1", {}) if metrics else {}
        cvss_score = cvss_v3.get("baseScore")
        vector_string = cvss_v3.get("vectorString", "N/A")

        affected = adp.get("affected", [])
        affected_products = [
            f"{item.get('vendor','unknown')}:{item.get('product','unknown')}"
            for item in affected
        ]
        cpe_matches = [
            cpe for item in affected for cpe in item.get("cpes", [])
        ]

        return CVE(
            cve_id=cve_id,
            description=description,
            cvss_score=cvss_score,
            affected_products=affected_products,
            cpe_matches=cpe_matches,
            vector_string=vector_string
        )
