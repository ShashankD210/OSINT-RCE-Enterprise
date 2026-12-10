from datetime import datetime, timedelta
from typing import List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import and_, desc, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.v1.endpoints.auth import get_current_active_user
from app.core.exceptions import NotFoundError
from app.db.session import get_db
from app.models.asset import Asset
from app.models.user import User
from app.models.vulnerability import Vulnerability, vulnerability_assets
from app.schemas.risk import (AssetRiskScore, PortfolioRisk,
                              RiskCalculationRequest, RiskCalculationResponse,
                              RiskLevel, RiskReport, RiskTrend)

router = APIRouter()


def calculate_risk_level(score: float) -> RiskLevel:
    if score >= 9.0:
        return RiskLevel.CRITICAL
    elif score >= 7.0:
        return RiskLevel.HIGH
    elif score >= 4.0:
        return RiskLevel.MEDIUM
    elif score > 0:
        return RiskLevel.LOW
    return RiskLevel.NONE


@router.get("/assets/{asset_id}", response_model=AssetRiskScore)
async def get_asset_risk(
    asset_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Asset)
        .options(selectinload(Asset.vulnerabilities).selectinload(Vulnerability.assets))
        .where(
            Asset.id == asset_id, Asset.organization_id == current_user.organization_id
        )
    )
    asset = result.scalar_one_or_none()
    if not asset:
        raise NotFoundError("Asset not found")

    vuln_result = await db.execute(
        select(Vulnerability)
        .join(vulnerability_assets)
        .where(vulnerability_assets.c.asset_id == asset_id)
    )
    vulnerabilities = vuln_result.scalars().all()

    vuln_count = len(vulnerabilities)
    critical_vulns = sum(1 for v in vulnerabilities if v.severity.value == "critical")
    high_vulns = sum(1 for v in vulnerabilities if v.severity.value == "high")

    cvss_scores = [v.cvss_score for v in vulnerabilities if v.cvss_score is not None]
    max_cvss = max(cvss_scores) if cvss_scores else 0.0
    avg_cvss = sum(cvss_scores) / len(cvss_scores) if cvss_scores else 0.0

    exploit_counts = {
        "active_exploitation": sum(
            1
            for v in vulnerabilities
            if v.exploit_status.value == "active_exploitation"
        ),
        "exploit_available": sum(
            1 for v in vulnerabilities if v.exploit_status.value == "exploit_available"
        ),
        "poc_available": sum(
            1 for v in vulnerabilities if v.exploit_status.value == "poc_available"
        ),
    }

    criticality_weights = {
        "critical": 1.5,
        "high": 1.2,
        "medium": 1.0,
        "low": 0.8,
        "info": 0.5,
    }
    criticality_weight = criticality_weights.get(asset.criticality.value, 1.0)

    base_score = min(max_cvss * 0.6 + avg_cvss * 0.4, 10.0)
    exploit_bonus = (
        exploit_counts["active_exploitation"] * 1.5
        + exploit_counts["exploit_available"] * 1.0
        + exploit_counts["poc_available"] * 0.5
    )
    criticality_bonus = (criticality_weight - 1.0) * 2.0

    risk_score = min(base_score + exploit_bonus + criticality_bonus, 10.0)

    risk_factors = [
        RiskFactor(
            name="Maximum CVSS",
            value=max_cvss,
            weight=0.6,
            description="Highest CVSS score among vulnerabilities",
        ),
        RiskFactor(
            name="Average CVSS",
            value=avg_cvss,
            weight=0.4,
            description="Average CVSS score across vulnerabilities",
        ),
        RiskFactor(
            name="Active Exploitation",
            value=exploit_counts["active_exploitation"],
            weight=1.5,
            description="Vulnerabilities with active exploitation in the wild",
        ),
        RiskFactor(
            name="Exploit Available",
            value=exploit_counts["exploit_available"],
            weight=1.0,
            description="Vulnerabilities with public exploits",
        ),
        RiskFactor(
            name="Asset Criticality",
            value=criticality_weight,
            weight=2.0,
            description="Business criticality of the asset",
        ),
    ]

    return AssetRiskScore(
        asset_id=asset.id,
        asset_name=asset.name,
        asset_value=asset.value,
        risk_score=round(risk_score, 1),
        risk_level=calculate_risk_level(risk_score),
        risk_factors=risk_factors,
        vulnerability_count=vuln_count,
        critical_vulns=critical_vulns,
        high_vulns=high_vulns,
        last_calculated=datetime.utcnow(),
        trend=RiskTrend.STABLE,
        trend_change=0.0,
    )


@router.get("/portfolio", response_model=PortfolioRisk)
async def get_portfolio_risk(
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    assets_result = await db.execute(
        select(Asset).where(Asset.organization_id == current_user.organization_id)
    )
    assets = assets_result.scalars().all()

    if not assets:
        return PortfolioRisk(
            overall_score=0.0,
            overall_level=RiskLevel.NONE,
            total_assets=0,
            assets_at_risk=0,
            critical_assets=0,
            high_risk_assets=0,
            by_criticality={},
            by_type={},
            top_risks=[],
            risk_trend=RiskTrend.STABLE,
            trend_data=[],
        )

    asset_risks = []
    for asset in assets:
        risk_score = asset.risk_score
        asset_risks.append(
            AssetRiskScore(
                asset_id=asset.id,
                asset_name=asset.name,
                asset_value=asset.value,
                risk_score=risk_score,
                risk_level=calculate_risk_level(risk_score),
                risk_factors=[],
                vulnerability_count=0,
                critical_vulns=0,
                high_vulns=0,
                last_calculated=datetime.utcnow(),
            )
        )

    asset_risks.sort(key=lambda x: x.risk_score, reverse=True)

    total_assets = len(assets)
    assets_at_risk = sum(1 for a in asset_risks if a.risk_score > 0)
    critical_assets = sum(1 for a in asset_risks if a.risk_level == RiskLevel.CRITICAL)
    high_risk_assets = sum(1 for a in asset_risks if a.risk_level == RiskLevel.HIGH)

    if asset_risks:
        overall_score = sum(a.risk_score for a in asset_risks) / len(asset_risks)
    else:
        overall_score = 0.0

    criticality_result = await db.execute(
        select(Asset.criticality, func.count(Asset.id))
        .where(Asset.organization_id == current_user.organization_id)
        .group_by(Asset.criticality)
    )
    by_criticality = {row[0].value: row[1] for row in criticality_result}

    type_result = await db.execute(
        select(Asset.type, func.count(Asset.id))
        .where(Asset.organization_id == current_user.organization_id)
        .group_by(Asset.type)
    )
    by_type = {row[0].value: row[1] for row in type_result}

    return PortfolioRisk(
        overall_score=round(overall_score, 1),
        overall_level=calculate_risk_level(overall_score),
        total_assets=total_assets,
        assets_at_risk=assets_at_risk,
        critical_assets=critical_assets,
        high_risk_assets=high_risk_assets,
        by_criticality=by_criticality,
        by_type=by_type,
        top_risks=asset_risks[:10],
        risk_trend=RiskTrend.STABLE,
        trend_data=[],
    )


@router.post("/calculate", response_model=RiskCalculationResponse)
async def calculate_risk(
    calc_request: RiskCalculationRequest,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.tasks.risk_calculation import calculate_portfolio_risk

    task = calculate_portfolio_risk.delay(
        organization_id=str(current_user.organization_id),
        asset_ids=[str(a) for a in calc_request.asset_ids]
        if calc_request.asset_ids
        else None,
        include_vulnerabilities=calc_request.include_vulnerabilities,
        include_threat_intel=calc_request.include_threat_intel,
        include_business_context=calc_request.include_business_context,
        custom_weights=calc_request.custom_weights,
    )
    return RiskCalculationResponse(
        calculation_id=uuid4(),
        status="started",
        started_at=datetime.utcnow(),
        estimated_completion=datetime.utcnow() + timedelta(minutes=5),
    )


@router.get("/report", response_model=RiskReport)
async def generate_risk_report(
    days: int = Query(30, ge=1, le=365),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    end_date = datetime.utcnow()
    start_date = end_date - timedelta(days=days)

    portfolio = await get_portfolio_risk(current_user, db)

    executive_summary = (
        f"Risk assessment for the period {start_date.strftime('%Y-%m-%d')} to {end_date.strftime('%Y-%m-%d')}. "
        f"Overall risk level: {portfolio.overall_level.value.upper()} ({portfolio.overall_score}/10). "
        f"Total assets: {portfolio.total_assets}, Assets at risk: {portfolio.assets_at_risk}. "
        f"Critical assets: {portfolio.critical_assets}, High-risk assets: {portfolio.high_risk_assets}."
    )

    key_findings = []
    if portfolio.critical_assets > 0:
        key_findings.append(
            f"{portfolio.critical_assets} assets at CRITICAL risk level requiring immediate attention"
        )
    if portfolio.high_risk_assets > 0:
        key_findings.append(f"{portfolio.high_risk_assets} assets at HIGH risk level")
    if portfolio.assets_at_risk == 0:
        key_findings.append("No assets currently at risk")

    recommendations = [
        "Prioritize patching of critical and high-severity vulnerabilities",
        "Implement compensating controls for assets that cannot be patched immediately",
        "Review and update asset criticality classifications quarterly",
        "Enable continuous monitoring for high-value assets",
        "Conduct regular penetration testing on critical infrastructure",
    ]

    return RiskReport(
        report_id=uuid4(),
        generated_at=datetime.utcnow(),
        period_start=start_date,
        period_end=end_date,
        portfolio_risk=portfolio,
        executive_summary=executive_summary,
        key_findings=key_findings,
        recommendations=recommendations,
        compliance_gaps=[],
    )
