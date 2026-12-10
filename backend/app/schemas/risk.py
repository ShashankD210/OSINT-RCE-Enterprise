from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class RiskTrend(str, Enum):
    INCREASING = "increasing"
    DECREASING = "decreasing"
    STABLE = "stable"


class RiskFactor(BaseModel):
    name: str
    value: float
    weight: float
    description: str


class AssetRiskScore(BaseModel):
    asset_id: UUID
    asset_name: str
    asset_value: str
    risk_score: float = Field(ge=0, le=10)
    risk_level: RiskLevel
    risk_factors: List[RiskFactor]
    vulnerability_count: int
    critical_vulns: int
    high_vulns: int
    last_calculated: datetime
    trend: RiskTrend = RiskTrend.STABLE
    trend_change: float = 0.0


class PortfolioRisk(BaseModel):
    overall_score: float = Field(ge=0, le=10)
    overall_level: RiskLevel
    total_assets: int
    assets_at_risk: int
    critical_assets: int
    high_risk_assets: int
    by_criticality: Dict[str, int]
    by_type: Dict[str, int]
    top_risks: List[AssetRiskScore]
    risk_trend: RiskTrend
    trend_data: List[Dict[str, Any]]


class RiskCalculationRequest(BaseModel):
    asset_ids: Optional[List[UUID]] = None
    include_vulnerabilities: bool = True
    include_threat_intel: bool = True
    include_business_context: bool = True
    custom_weights: Optional[Dict[str, float]] = None


class RiskCalculationResponse(BaseModel):
    calculation_id: UUID
    status: str
    started_at: datetime
    estimated_completion: Optional[datetime] = None


class RiskReport(BaseModel):
    report_id: UUID
    generated_at: datetime
    period_start: datetime
    period_end: datetime
    portfolio_risk: PortfolioRisk
    executive_summary: str
    key_findings: List[str]
    recommendations: List[str]
    compliance_gaps: List[Dict[str, Any]]
