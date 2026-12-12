from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field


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


# =============================================================================
# Environment Scanner Schemas
# =============================================================================

class ScanCategory(str, Enum):
    RCE = "rce"
    CVE = "cve"
    VULNERABILITY = "vulnerability"
    MISCONFIGURATION = "misconfiguration"
    INFO_DISCLOSURE = "info_disclosure"
    EXPOSED_SERVICE = "exposed_service"
    SSL_TLS = "ssl_tls"


class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class EnvironmentScanTarget(BaseModel):
    target: str = Field(..., min_length=1, max_length=500)
    target_type: TargetType = TargetType.AUTO
    metadata: Dict[str, Any] = {}


class EnvironmentFinding(BaseModel):
    id: str
    target: str
    target_type: str
    category: ScanCategory
    title: str
    description: str
    severity: FindingSeverity
    cvss_score: float
    cve_id: Optional[str] = None
    evidence: Dict[str, Any] = {}
    remediation: str = ""
    references: List[str] = []
    discovered_at: datetime


class EnvironmentScanStats(BaseModel):
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class EnvironmentScanRequest(BaseModel):
    targets: List[str] = Field(..., min_length=1, max_length=100)
    output_formats: List[str] = Field(default=["json", "html", "pdf"])
    include_remediation: bool = True


class EnvironmentScanResponse(BaseModel):
    scan_id: str
    targets: List[EnvironmentScanTarget]
    findings: List[EnvironmentFinding]
    stats: EnvironmentScanStats
    started_at: datetime
    completed_at: datetime
    duration_seconds: float
    report_paths: Dict[str, Optional[str]] = {}


class EnvironmentScanHistoryItem(BaseModel):
    scan_id: str
    targets: List[str]
    total_findings: int
    critical_findings: int
    high_findings: int
    status: str
    created_at: datetime
    report_paths: Dict[str, Optional[str]] = {}
