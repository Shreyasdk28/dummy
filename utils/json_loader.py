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
        """Parse your specific JSON format"""
        adp = data["containers"]["adp"][0]  # ADP container has enriched data
        return CVE(
            cve_id=data["cveMetadata"]["cveId"],
            description=data["containers"]["cna"]["descriptions"][0]["value"],
            cvss_score=adp["metrics"][0]["cvssV3_1"]["baseScore"],
            affected_products=[
                f"{item['vendor']}:{item['product']}" 
                for item in adp.get("affected", [])
            ],
            cpe_matches=[
                cpe for item in adp.get("affected", [])
                for cpe in item.get("cpes", [])
            ],
            vector_string=adp["metrics"][0]["cvssV3_1"]["vectorString"]
        )