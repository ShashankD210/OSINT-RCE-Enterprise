from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Body, Depends, Query, status
from sqlalchemy import and_, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.v1.endpoints.auth import get_current_active_user
from app.core.exceptions import NotFoundError, ValidationError
from app.db.session import get_db
from app.models.asset import Asset
from app.models.scan import Scan as ScanModel, ScanStatus, ScanType
from app.models.user import User
from app.schemas.osint import (DirectScanRequest, OSINTQueryRequest, OSINTQueryResponse,
                               OSINTSource, Scan as ScanSchema, ScanCreate, ScanListResponse,
                               ScanUpdate, ThreatIntelResult)
from app.tasks.osint_scans import run_scan

router = APIRouter()


@router.post("/scan", response_model=Dict[str, Any])
async def direct_scan(
    scan_request: DirectScanRequest = Body(...),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    """Direct scan a target (URL, IP, or domain) without creating an asset."""
    now = datetime.utcnow()
    scan = ScanModel(
        id=uuid4(),
        organization_id=current_user.organization_id,
        name=f"Direct scan: {scan_request.target}",
        scan_types=scan_request.scan_types,
        targets=[scan_request.target],
        options={"ports": scan_request.ports} if scan_request.ports else {},
        status=ScanStatus.PENDING,
        created_at=now,
        updated_at=now,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    task = run_scan.delay(str(scan.id))

    scan.status = ScanStatus.RUNNING
    scan.started_at = datetime.utcnow()
    await db.commit()
    await db.refresh(scan)

    return {"scan_id": str(scan.id), "status": "running", "message": "Scan started"}


@router.get("/scans", response_model=ScanListResponse)
async def list_scans(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None,
    scan_type: Optional[str] = None,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(Scan).where(Scan.organization_id == current_user.organization_id)

    if status:
        query = query.where(Scan.status == status)
    if scan_type:
        query = query.where(Scan.scan_types.contains([scan_type]))

    total_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(total_query)

    query = (
        query.order_by(desc(Scan.created_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    result = await db.execute(query)
    scans = result.scalars().all()

    total_pages = (total + page_size - 1) // page_size

    return ScanListResponse(
        scans=scans,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/scans/{scan_id}", response_model=ScanSchema)
async def get_scan(
    scan_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ScanModel)
        .options(selectinload(ScanModel.asset))
        .where(ScanModel.id == scan_id, ScanModel.organization_id == current_user.organization_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise NotFoundError("Scan not found")
    return scan


@router.post("/scans", response_model=ScanSchema, status_code=status.HTTP_201_CREATED)
async def create_scan(
    scan_data: ScanCreate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    if scan_data.asset_ids:
        assets_result = await db.execute(
            select(Asset).where(
                Asset.id.in_(scan_data.asset_ids),
                Asset.organization_id == current_user.organization_id,
            )
        )
        assets = assets_result.scalars().all()
        if len(assets) != len(scan_data.asset_ids):
            raise ValidationError("One or more assets not found")
    else:
        assets = []

    scan = ScanModel(
        **scan_data.model_dump(exclude={"asset_ids"}),
        organization_id=current_user.organization_id,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    return scan


@router.patch("/scans/{scan_id}", response_model=ScanSchema)
async def update_scan(
    scan_id: UUID,
    scan_update: ScanUpdate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ScanModel).where(
            ScanModel.id == scan_id, ScanModel.organization_id == current_user.organization_id
        )
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise NotFoundError("Scan not found")

    if scan.status in ["running", "completed"]:
        raise ValidationError("Cannot update a running or completed scan")

    update_data = scan_update.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(scan, field, value)

    await db.commit()
    await db.refresh(scan)
    return scan


@router.post("/scans/{scan_id}/start", response_model=ScanSchema)
async def start_scan(
    scan_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ScanModel).where(
            ScanModel.id == scan_id, ScanModel.organization_id == current_user.organization_id
        )
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise NotFoundError("Scan not found")

    if scan.status != "pending":
        raise ValidationError("Scan can only be started from pending status")

    from app.tasks.osint_scans import run_scan

    task = run_scan.delay(str(scan.id))

    scan.status = "running"
    scan.started_at = datetime.utcnow()
    await db.commit()
    await db.refresh(scan)
    return scan


@router.post("/scans/{scan_id}/cancel", response_model=ScanSchema)
async def cancel_scan(
    scan_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ScanModel).where(
            ScanModel.id == scan_id, ScanModel.organization_id == current_user.organization_id
        )
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise NotFoundError("Scan not found")

    if scan.status not in ["pending", "running"]:
        raise ValidationError("Scan cannot be cancelled")

    scan.status = "cancelled"
    scan.completed_at = datetime.utcnow()
    await db.commit()
    await db.refresh(scan)
    return scan


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(
    scan_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ScanModel).where(
            ScanModel.id == scan_id, ScanModel.organization_id == current_user.organization_id
        )
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise NotFoundError("Scan not found")

    await db.delete(scan)
    await db.commit()


@router.post("/query", response_model=OSINTQueryResponse)
async def query_threat_intel(
    query_request: OSINTQueryRequest,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.threat_intel import query_threat_intelligence

    start_time = datetime.utcnow()

    results = await query_threat_intelligence(
        query=query_request.query,
        sources=query_request.sources,
        limit=query_request.limit,
    )

    query_time_ms = int((datetime.utcnow() - start_time).total_seconds() * 1000)

    return OSINTQueryResponse(
        query=query_request.query,
        results=results,
        total=len(results),
        sources_queried=[s.value for s in (query_request.sources or [])],
        query_time_ms=query_time_ms,
    )


@router.get("/sources", response_model=List[Dict[str, Any]])
async def list_sources(
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    return [
        {
            "id": source.value,
            "name": source.value.upper(),
            "description": f"{source.value.upper()} threat intelligence",
            "enabled": True,
            "rate_limit": "100/minute",
        }
        for source in OSINTSource
    ]


@router.get("/subdomains/{domain}", response_model=List[Dict[str, Any]])
async def get_subdomains(
    domain: str,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.osint import enumerate_subdomains

    subdomains = await enumerate_subdomains(domain)
    return subdomains


@router.get("/ports/{target}", response_model=List[Dict[str, Any]])
async def get_port_scan(
    target: str,
    ports: Optional[str] = Query(None, description="Comma-separated ports or ranges"),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.osint import scan_ports

    port_list = None
    if ports:
        port_list = []
        for part in ports.split(","):
            if "-" in part:
                start, end = map(int, part.split("-"))
                port_list.extend(range(start, end + 1))
            else:
                port_list.append(int(part))

    results = await scan_ports(target, port_list)
    return results


@router.get("/ssl/{domain}", response_model=Dict[str, Any])
async def get_ssl_info(
    domain: str,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.osint import get_ssl_certificate

    ssl_info = await get_ssl_certificate(domain)
    return ssl_info
