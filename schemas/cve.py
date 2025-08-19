from pydantic import BaseModel
from typing import Optional

class CVE(BaseModel):
    id: str
    description: Optional[str] = None
    published_date: Optional[str] = None
    severity: Optional[str] = None
