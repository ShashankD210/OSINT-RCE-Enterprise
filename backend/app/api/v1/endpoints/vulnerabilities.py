from datetime import datetime, timedelta
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import desc, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.v1.endpoints.auth import get_current_active_user
from app.core.exceptions import NotFoundError, ValidationError
from app.db.session import get_db
from app.models.asset import Asset
from app.models.user import User
from app.models.vulnerability import Vulnerability as VulnerabilityModel
from app.schemas.vulnerabilities import (CVEInfo, CVESyncRequest,
                                         Vulnerability, VulnerabilityCreate,
                                         VulnerabilityListResponse,
                                         VulnerabilityStatistics,
                                         VulnerabilityUpdate)

router = APIRouter()


@router.get("", response_model=VulnerabilityListResponse)
async def list_vulnerabilities(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    exploit_status: Optional[str] = None,
    cve_id: Optional[str] = None,
    cwe_id: Optional[str] = None,
    search: Optional[str] = None,
    min_cvss: Optional[float] = Query(None, ge=0, le=10),
    max_cvss: Optional[float] = Query(None, ge=0, le=10),
    days: Optional[int] = Query(None, ge=1, le=365),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(Vulnerability).where(
        VulnerabilityModel.organization_id == current_user.organization_id
    )

    if severity:
        query = query.where(VulnerabilityModel.severity == severity)
    if status:
        query = query.where(VulnerabilityModel.status == status)
    if exploit_status:
        query = query.where(VulnerabilityModel.exploit_status == exploit_status)
    if cve_id:
        query = query.where(VulnerabilityModel.cve_id.ilike(f"%{cve_id}%"))
    if cwe_id:
        query = query.where(VulnerabilityModel.cwe_ids.contains([cwe_id]))
    if search:
        query = query.where(
            or_(
                VulnerabilityModel.title.ilike(f"%{search}%"),
                VulnerabilityModel.description.ilike(f"%{search}%"),
                VulnerabilityModel.cve_id.ilike(f"%{search}%"),
            )
        )
    if min_cvss is not None:
        query = query.where(VulnerabilityModel.cvss_score >= min_cvss)
    if max_cvss is not None:
        query = query.where(VulnerabilityModel.cvss_score <= max_cvss)
    if days:
        cutoff = datetime.utcnow() - timedelta(days=days)
        query = query.where(VulnerabilityModel.discovered_at >= cutoff)

    total_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(total_query)

    query = (
        query.order_by(
            desc(VulnerabilityModel.cvss_score), desc(VulnerabilityModel.discovered_at)
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    result = await db.execute(query)
    vulnerabilities = result.scalars().all()

    total_pages = (total + page_size - 1) // page_size

    return VulnerabilityListResponse(
        vulnerabilities=vulnerabilities,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/statistics", response_model=VulnerabilityStatistics)
async def get_vulnerability_statistics(
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    org_id = current_user.organization_id

    total = await db.scalar(
        select(func.count(VulnerabilityModel.id)).where(
            VulnerabilityModel.organization_id == org_id
        )
    )

    severity_result = await db.execute(
        select(VulnerabilityModel.severity, func.count(VulnerabilityModel.id))
        .where(VulnerabilityModel.organization_id == org_id)
        .group_by(VulnerabilityModel.severity)
    )
    by_severity = {row[0].value: row[1] for row in severity_result}

    status_result = await db.execute(
        select(VulnerabilityModel.status, func.count(VulnerabilityModel.id))
        .where(VulnerabilityModel.organization_id == org_id)
        .group_by(VulnerabilityModel.status)
    )
    by_status = {row[0].value: row[1] for row in status_result}

    exploit_result = await db.execute(
        select(VulnerabilityModel.exploit_status, func.count(VulnerabilityModel.id))
        .where(VulnerabilityModel.organization_id == org_id)
        .group_by(VulnerabilityModel.exploit_status)
    )
    by_exploit_status = {row[0].value: row[1] for row in exploit_result}

    trending_query = text(
        """
        SELECT cve_id, title, severity, cvss_score, count(*) as mention_count
        FROM vulnerabilities
        WHERE organization_id = :org_id
        AND discovered_at >= NOW() - INTERVAL '7 days'
        GROUP BY cve_id, title, severity, cvss_score
        ORDER BY mention_count DESC, cvss_score DESC
        LIMIT 10
    """
    )
    trending_result = await db.execute(trending_query, {"org_id": org_id})
    trending = [
        {
            "cve_id": row[0],
            "title": row[1],
            "severity": row[2],
            "cvss_score": row[3],
            "mention_count": row[4],
        }
        for row in trending_result
    ]

    top_assets_query = text(
        """
        SELECT a.id, a.name, a.value, count(va.vulnerability_id) as vuln_count
        FROM assets a
        JOIN vulnerability_assets va ON a.id = va.asset_id
        JOIN vulnerabilities v ON va.vulnerability_id = v.id
        WHERE v.organization_id = :org_id
        GROUP BY a.id, a.name, a.value
        ORDER BY vuln_count DESC
        LIMIT 10
    """
    )
    top_assets_result = await db.execute(top_assets_query, {"org_id": org_id})
    top_affected_assets = [
        {
            "asset_id": str(row[0]),
            "name": row[1],
            "value": row[2],
            "vulnerability_count": row[3],
        }
        for row in top_assets_result
    ]

    return VulnerabilityStatistics(
        total=total,
        by_severity=by_severity,
        by_status=by_status,
        by_exploit_status=by_exploit_status,
        trending=trending,
        top_affected_assets=top_affected_assets,
    )


@router.get("/{vuln_id}", response_model=Vulnerability)
async def get_vulnerability(
    vuln_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Vulnerability)
        .options(selectinload(VulnerabilityModel.assets))
        .where(
            VulnerabilityModel.id == vuln_id,
            VulnerabilityModel.organization_id == current_user.organization_id,
        )
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise NotFoundError("Vulnerability not found")
    return vuln


@router.post("", response_model=Vulnerability, status_code=status.HTTP_201_CREATED)
async def create_vulnerability(
    vuln_data: VulnerabilityCreate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    if vuln_data.cve_id:
        existing = await db.execute(
            select(Vulnerability).where(
                VulnerabilityModel.cve_id == vuln_data.cve_id,
                VulnerabilityModel.organization_id == current_user.organization_id,
            )
        )
        if existing.scalar_one_or_none():
            raise ValidationError("Vulnerability with this CVE ID already exists")

    vuln = Vulnerability(
        **vuln_data.model_dump(exclude={"affected_assets"}),
        organization_id=current_user.organization_id,
    )
    db.add(vuln)
    await db.flush()

    if vuln_data.affected_assets:
        assets_result = await db.execute(
            select(Asset).where(
                Asset.id.in_(vuln_data.affected_assets),
                Asset.organization_id == current_user.organization_id,
            )
        )
        assets = assets_result.scalars().all()
        vuln.assets.extend(assets)

    await db.commit()
    await db.refresh(vuln)
    return vuln


@router.patch("/{vuln_id}", response_model=Vulnerability)
async def update_vulnerability(
    vuln_id: UUID,
    vuln_update: VulnerabilityUpdate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Vulnerability).where(
            VulnerabilityModel.id == vuln_id,
            VulnerabilityModel.organization_id == current_user.organization_id,
        )
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise NotFoundError("Vulnerability not found")

    update_data = vuln_update.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(vuln, field, value)

    await db.commit()
    await db.refresh(vuln)
    return vuln


@router.delete("/{vuln_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_vulnerability(
    vuln_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Vulnerability).where(
            VulnerabilityModel.id == vuln_id,
            VulnerabilityModel.organization_id == current_user.organization_id,
        )
    )
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise NotFoundError("Vulnerability not found")

    await db.delete(vuln)
    await db.commit()


@router.post("/sync", status_code=status.HTTP_202_ACCEPTED)
async def sync_cves(
    sync_request: CVESyncRequest,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.tasks.vuln_sync import sync_nvd_cves

    task = sync_nvd_cves.delay(
        organization_id=str(current_user.organization_id),
        start_date=sync_request.start_date.isoformat()
        if sync_request.start_date
        else None,
        end_date=sync_request.end_date.isoformat() if sync_request.end_date else None,
        severity_filter=[s.value for s in sync_request.severity_filter]
        if sync_request.severity_filter
        else None,
        keyword_filter=sync_request.keyword_filter,
    )
    return {"task_id": task.id, "status": "started"}


@router.get("/cve/{cve_id}", response_model=CVEInfo)
async def get_cve_info(
    cve_id: str,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.nvd import fetch_cve_details

    cve_data = await fetch_cve_details(cve_id)
    if not cve_data:
        raise NotFoundError("CVE not found")
    return cve_data
