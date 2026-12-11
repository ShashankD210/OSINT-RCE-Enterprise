from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field, HttpUrl


class ScanType(str, Enum):
    SUBDOMAIN_ENUMERATION = "subdomain_enumeration"
    PORT_SCAN = "port_scan"
    SERVICE_DETECTION = "service_detection"
    SSL_CERTIFICATE = "ssl_certificate"
    DNS_RECORDS = "dns_records"
    WHOIS = "whois"
    TECHNOLOGY_DETECTION = "technology_detection"
    CONTENT_DISCOVERY = "content_discovery"
    VULNERABILITY_SCAN = "vulnerability_scan"
    THREAT_INTELLIGENCE = "threat_intelligence"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class OSINTSource(str, Enum):
    SHODAN = "shodan"
    CENSYS = "censys"
    VIRUSTOTAL = "virustotal"
    NVD = "nvd"
    ALIENVAULT = "alienvault"
    ABUSEIPDB = "abuseipdb"
    GREYNOISE = "greynoise"
    BINARYEDGE = "binaryedge"
    FOFA = "fofa"
    ZOOMEYE = "zoomeye"


class ScanBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    scan_types: List[ScanType]
    targets: List[str] = Field(..., min_length=1)
    options: Dict[str, Any] = {}


class ScanCreate(ScanBase):
    asset_ids: Optional[List[UUID]] = None


class ScanUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    scan_types: Optional[List[ScanType]] = None
    targets: Optional[List[str]] = None
    options: Optional[Dict[str, Any]] = None


class DirectScanRequest(BaseModel):
    target: str
    scan_types: List[ScanType] = [
        ScanType.SUBDOMAIN_ENUMERATION,
        ScanType.PORT_SCAN,
        ScanType.SERVICE_DETECTION,
        ScanType.SSL_CERTIFICATE,
        ScanType.DNS_RECORDS,
        ScanType.WHOIS,
        ScanType.TECHNOLOGY_DETECTION,
    ]
    ports: Optional[List[int]] = None


class ScanInDB(ScanBase):
    id: UUID
    organization_id: UUID
    status: ScanStatus = ScanStatus.PENDING
    progress: int = 0
    results: Dict[str, Any] = {}
    error: Optional[str] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class Scan(ScanInDB):
    pass


class ScanListResponse(BaseModel):
    scans: List[Scan]
    total: int
    page: int
    page_size: int
    total_pages: int


class SubdomainResult(BaseModel):
    subdomain: str
    source: str
    ip_addresses: List[str] = []
    cname: Optional[str] = None
    status_code: Optional[int] = None
    title: Optional[str] = None
    technologies: List[str] = []
    discovered_at: datetime


class PortScanResult(BaseModel):
    ip: str
    port: int
    protocol: str
    state: str
    service: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    ssl_info: Optional[Dict[str, Any]] = None


class SSLResult(BaseModel):
    domain: str
    issuer: str
    subject: str
    valid_from: datetime
    valid_to: datetime
    san: List[str] = []
    fingerprint: str
    grade: Optional[str] = None
    issues: List[str] = []


class TechnologyResult(BaseModel):
    name: str
    version: Optional[str] = None
    categories: List[str] = []
    confidence: int = 100


class ThreatIntelResult(BaseModel):
    indicator: str
    type: str
    source: OSINTSource
    tags: List[str] = []
    confidence: int
    first_seen: datetime
    last_seen: datetime
    description: Optional[str] = None
    context: Dict[str, Any] = {}


class OSINTQueryRequest(BaseModel):
    query: str
    sources: Optional[List[OSINTSource]] = None
    limit: int = Field(100, ge=1, le=1000)


class OSINTQueryResponse(BaseModel):
    query: str
    results: List[ThreatIntelResult]
    total: int
    sources_queried: List[str]
    query_time_ms: int
