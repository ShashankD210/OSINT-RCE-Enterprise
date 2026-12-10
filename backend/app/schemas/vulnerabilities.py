from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class VulnerabilitySeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"


class VulnerabilityStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    REMEDIATED = "remediated"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    IGNORED = "ignored"


class ExploitStatus(str, Enum):
    NOT_AVAILABLE = "not_available"
    POC_AVAILABLE = "poc_available"
    EXPLOIT_AVAILABLE = "exploit_available"
    ACTIVE_EXPLOITATION = "active_exploitation"


class VulnerabilityBase(BaseModel):
    cve_id: Optional[str] = Field(None, pattern=r"^CVE-\d{4}-\d{4,}$")
    title: str = Field(..., min_length=1, max_length=500)
    description: Optional[str] = None
    severity: VulnerabilitySeverity = VulnerabilitySeverity.UNKNOWN
    cvss_score: Optional[float] = Field(None, ge=0, le=10)
    cvss_vector: Optional[str] = None
    cwe_ids: List[str] = []
    references: List[str] = []
    tags: List[str] = []


class VulnerabilityCreate(VulnerabilityBase):
    affected_assets: List[UUID] = []


class VulnerabilityUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=500)
    description: Optional[str] = None
    severity: Optional[VulnerabilitySeverity] = None
    cvss_score: Optional[float] = Field(None, ge=0, le=10)
    cvss_vector: Optional[str] = None
    cwe_ids: Optional[List[str]] = None
    references: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    status: Optional[VulnerabilityStatus] = None
    exploit_status: Optional[ExploitStatus] = None
    remediation: Optional[str] = None


class VulnerabilityInDB(VulnerabilityBase):
    id: UUID
    organization_id: UUID
    status: VulnerabilityStatus = VulnerabilityStatus.OPEN
    exploit_status: ExploitStatus = ExploitStatus.NOT_AVAILABLE
    remediation: Optional[str] = None
    published_at: Optional[datetime] = None
    discovered_at: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class Vulnerability(VulnerabilityInDB):
    affected_assets_count: int = 0
    affected_assets: List[Dict[str, Any]] = []


class VulnerabilityListResponse(BaseModel):
    vulnerabilities: List[Vulnerability]
    total: int
    page: int
    page_size: int
    total_pages: int


class VulnerabilityStatistics(BaseModel):
    total: int
    by_severity: Dict[str, int]
    by_status: Dict[str, int]
    by_exploit_status: Dict[str, int]
    trending: List[Dict[str, Any]]
    top_affected_assets: List[Dict[str, Any]]


class CVESyncRequest(BaseModel):
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    severity_filter: Optional[List[VulnerabilitySeverity]] = None
    keyword_filter: Optional[str] = None


class CVEInfo(BaseModel):
    cve_id: str
    title: str
    description: str
    severity: VulnerabilitySeverity
    cvss_score: Optional[float]
    cvss_vector: Optional[str]
    cwe_ids: List[str]
    references: List[str]
    published_at: datetime
    last_modified: datetime
    exploit_status: ExploitStatus
    affected_products: List[Dict[str, Any]]
