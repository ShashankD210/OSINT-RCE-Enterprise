from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field, HttpUrl


class TargetType(str, Enum):
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    AUTO = "auto"


class BBPSource(str, Enum):
    HACKERONE = "hackerone"
    BUGCROWD = "bugcrowd"
    INTIGRITI = "intigriti"
    YESWEHACK = "yeswehack"
    HACKENPROOF = "hackenproof"
    ALL = "all"


class RCEScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=500)
    target_type: TargetType = TargetType.AUTO
    deep_scan: bool = False
    check_known_cves: bool = True
    check_bbp_programs: bool = True


class RCEFinding(BaseModel):
    target: str
    target_type: str
    vulnerability_type: str
    cve_id: Optional[str] = None
    severity: str
    cvss_score: float
    description: str
    evidence: Dict[str, Any] = {}
    exploit_available: bool = False
    exploit_url: Optional[str] = None
    remediation: str
    references: List[str] = []
    discovered_at: datetime


class RCEScanResponse(BaseModel):
    scan_id: UUID
    target: str
    target_type: str
    status: str
    findings: List[RCEFinding]
    total_findings: int
    critical_findings: int
    high_findings: int
    started_at: datetime
    completed_at: Optional[datetime] = None


class BBPProgram(BaseModel):
    platform: str
    program_name: str
    handle: str
    url: str
    scope: List[str] = []
    out_of_scope: List[str] = []
    rewards: Dict[str, Any] = {}
    rce_relevant: bool = False


class BBPProgramsResponse(BaseModel):
    programs: List[BBPProgram]
    total: int
    rce_relevant_count: int


class RCEScanHistoryItem(BaseModel):
    scan_id: UUID
    target: str
    target_type: str
    status: str
    findings_count: int
    critical_count: int
    high_count: int
    created_at: datetime
