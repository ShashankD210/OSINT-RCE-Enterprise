from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from celery import shared_task
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.db.session import async_session_maker
from app.models.asset import Asset
from app.models.organization import Organization
from app.models.vulnerability import Vulnerability, vulnerability_assets


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def calculate_portfolio_risk(
    self,
    organization_id: str,
    asset_ids: Optional[List[str]] = None,
    include_vulnerabilities: bool = True,
    include_threat_intel: bool = True,
    include_business_context: bool = True,
    custom_weights: Optional[Dict[str, float]] = None,
):
    import asyncio

    async def _calculate():
        async with async_session_maker() as db:
            org_id = UUID(organization_id)

            query = select(Asset).where(Asset.organization_id == org_id)
            if asset_ids:
                query = query.where(Asset.id.in_([UUID(a) for a in asset_ids]))

            result = await db.execute(
                query.options(selectinload(Asset.vulnerabilities))
            )
            assets = result.scalars().all()

            risk_scores = {}
            for asset in assets:
                vuln_result = await db.execute(
                    select(Vulnerability)
                    .join(vulnerability_assets)
                    .where(vulnerability_assets.c.asset_id == asset.id)
                )
                vulnerabilities = vuln_result.scalars().all()

                vuln_count = len(vulnerabilities)
                critical_vulns = sum(
                    1 for v in vulnerabilities if v.severity.value == "critical"
                )
                high_vulns = sum(
                    1 for v in vulnerabilities if v.severity.value == "high"
                )

                cvss_scores = [
                    v.cvss_score for v in vulnerabilities if v.cvss_score is not None
                ]
                max_cvss = max(cvss_scores) if cvss_scores else 0.0
                avg_cvss = sum(cvss_scores) / len(cvss_scores) if cvss_scores else 0.0

                exploit_counts = {
                    "active_exploitation": sum(
                        1
                        for v in vulnerabilities
                        if v.exploit_status.value == "active_exploitation"
                    ),
                    "exploit_available": sum(
                        1
                        for v in vulnerabilities
                        if v.exploit_status.value == "exploit_available"
                    ),
                    "poc_available": sum(
                        1
                        for v in vulnerabilities
                        if v.exploit_status.value == "poc_available"
                    ),
                }

                criticality_weights = {
                    "critical": 1.5,
                    "high": 1.2,
                    "medium": 1.0,
                    "low": 0.8,
                    "info": 0.5,
                }
                criticality_weight = criticality_weights.get(
                    asset.criticality.value, 1.0
                )

                weights = custom_weights or {
                    "max_cvss": 0.3,
                    "avg_cvss": 0.2,
                    "active_exploitation": 1.5,
                    "exploit_available": 1.0,
                    "poc_available": 0.5,
                    "criticality": 2.0,
                }

                base_score = min(
                    max_cvss * weights["max_cvss"] + avg_cvss * weights["avg_cvss"],
                    10.0,
                )
                exploit_bonus = (
                    exploit_counts["active_exploitation"]
                    * weights["active_exploitation"]
                    + exploit_counts["exploit_available"] * weights["exploit_available"]
                    + exploit_counts["poc_available"] * weights["poc_available"]
                )
                criticality_bonus = (criticality_weight - 1.0) * weights["criticality"]

                risk_score = min(base_score + exploit_bonus + criticality_bonus, 10.0)
                risk_scores[str(asset.id)] = round(risk_score, 1)

                asset.risk_score = risk_scores[str(asset.id)]
                asset.last_scanned = datetime.utcnow()

            await db.commit()
            return {"updated": len(risk_scores), "scores": risk_scores}

    try:
        return asyncio.run(_calculate())
    except Exception as exc:
        raise self.retry(exc=exc)
