from pydantic import BaseModel
from typing import List, Optional

class CVE(BaseModel):
    cve_id: str
    description: str
    cvss_score: float
    affected_products: List[str]
    cpe_matches: List[str]
    remediation: Optional[str]