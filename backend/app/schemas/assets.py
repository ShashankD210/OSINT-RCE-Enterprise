from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field, HttpUrl


class AssetType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP_ADDRESS = "ip_address"
    CIDR = "cidr"
    URL = "url"
    SERVICE = "service"
    CERTIFICATE = "certificate"
    EMAIL = "email"
    SOCIAL_MEDIA = "social_media"
    MOBILE_APP = "mobile_app"
    CLOUD_RESOURCE = "cloud_resource"
    IOT_DEVICE = "iot_device"


class AssetStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    UNKNOWN = "unknown"
    DECOMMISSIONED = "decommissioned"


class AssetCriticality(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AssetBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    type: AssetType
    value: str = Field(..., min_length=1, max_length=500)
    description: Optional[str] = None
    tags: List[str] = []
    criticality: AssetCriticality = AssetCriticality.MEDIUM
    status: AssetStatus = AssetStatus.UNKNOWN
    metadata: Dict[str, Any] = {}


class AssetCreate(AssetBase):
    parent_id: Optional[UUID] = None


class AssetUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    type: Optional[AssetType] = None
    value: Optional[str] = Field(None, min_length=1, max_length=500)
    description: Optional[str] = None
    tags: Optional[List[str]] = None
    criticality: Optional[AssetCriticality] = None
    status: Optional[AssetStatus] = None
    metadata: Optional[Dict[str, Any]] = None
    parent_id: Optional[UUID] = None


class AssetInDB(AssetBase):
    id: UUID
    parent_id: Optional[UUID] = None
    organization_id: UUID
    discovered_at: datetime
    last_seen: datetime
    last_scanned: Optional[datetime] = None
    scan_status: str = "pending"
    risk_score: float = 0.0
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class Asset(AssetInDB):
    vulnerabilities_count: int = 0
    open_vulnerabilities: int = 0
    critical_vulnerabilities: int = 0
    children: List["Asset"] = Field(default_factory=list)

    class Config:
        from_attributes = True


class AssetResponse(AssetInDB):
    """Asset response schema without children relationship to avoid lazy loading issues"""

    vulnerabilities_count: int = 0
    open_vulnerabilities: int = 0
    critical_vulnerabilities: int = 0

    class Config:
        from_attributes = True


class AssetListResponse(BaseModel):
    assets: List[AssetResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class AssetScanRequest(BaseModel):
    scan_types: List[str] = ["port", "service", "vuln", "ssl"]
    force: bool = False


class AssetScanResponse(BaseModel):
    scan_id: UUID
    asset_id: UUID
    status: str
    started_at: datetime


class AssetBulkImport(BaseModel):
    assets: List[AssetCreate]


class AssetBulkImportResponse(BaseModel):
    imported: int
    failed: int
    errors: List[Dict[str, Any]]


class AssetStatistics(BaseModel):
    total_assets: int
    by_type: Dict[str, int]
    by_criticality: Dict[str, int]
    by_status: Dict[str, int]
    with_vulnerabilities: int
    risk_distribution: Dict[str, int]


Asset.model_rebuild()
