from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.v1.endpoints.auth import get_current_active_user
from app.core.exceptions import NotFoundError, ValidationError
from app.db.session import get_db
from app.models.asset import Asset as AssetModel
from app.models.scan import Scan
from app.models.user import User
from app.models.vulnerability import Vulnerability, vulnerability_assets
from app.schemas.assets import Asset as AssetSchema
from app.schemas.assets import (AssetBulkImport, AssetBulkImportResponse,
                                AssetCreate, AssetListResponse, AssetResponse,
                                AssetScanRequest, AssetScanResponse,
                                AssetStatistics, AssetUpdate)

router = APIRouter()


@router.get("", response_model=AssetListResponse)
async def list_assets(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    type: Optional[str] = None,
    status: Optional[str] = None,
    criticality: Optional[str] = None,
    search: Optional[str] = None,
    tags: Optional[List[str]] = Query(None),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(AssetModel).where(
        AssetModel.organization_id == current_user.organization_id
    )

    if type:
        query = query.where(AssetModel.type == type)
    if status:
        query = query.where(AssetModel.status == status)
    if criticality:
        query = query.where(AssetModel.criticality == criticality)
    if search:
        query = query.where(
            or_(
                AssetModel.name.ilike(f"%{search}%"),
                AssetModel.value.ilike(f"%{search}%"),
                AssetModel.description.ilike(f"%{search}%"),
            )
        )
    if tags:
        query = query.where(AssetModel.tags.overlap(tags))

    total_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(total_query)

    query = (
        query.order_by(desc(AssetModel.created_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    result = await db.execute(query)
    assets = result.scalars().all()

    total_pages = (total + page_size - 1) // page_size

    return AssetListResponse(
        assets=assets,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/statistics", response_model=AssetStatistics)
async def get_asset_statistics(
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    org_id = current_user.organization_id

    total = await db.scalar(
        select(func.count(AssetModel.id)).where(AssetModel.organization_id == org_id)
    )

    type_result = await db.execute(
        select(AssetModel.type, func.count(AssetModel.id))
        .where(AssetModel.organization_id == org_id)
        .group_by(AssetModel.type)
    )
    by_type = {row[0].value: row[1] for row in type_result}

    criticality_result = await db.execute(
        select(AssetModel.criticality, func.count(AssetModel.id))
        .where(AssetModel.organization_id == org_id)
        .group_by(AssetModel.criticality)
    )
    by_criticality = {row[0].value: row[1] for row in criticality_result}

    status_result = await db.execute(
        select(AssetModel.status, func.count(AssetModel.id))
        .where(AssetModel.organization_id == org_id)
        .group_by(AssetModel.status)
    )
    by_status = {row[0].value: row[1] for row in status_result}

    vuln_count = await db.scalar(
        select(func.count(AssetModel.id.distinct()))
        .join(AssetModel.vulnerabilities)
        .where(AssetModel.organization_id == org_id)
    )

    risk_result = await db.execute(
        select(
            func.case(
                (AssetModel.risk_score >= 9.0, "critical"),
                (AssetModel.risk_score >= 7.0, "high"),
                (AssetModel.risk_score >= 4.0, "medium"),
                (AssetModel.risk_score > 0, "low"),
                else_="none",
            ).label("risk_level"),
            func.count(AssetModel.id),
        )
        .where(AssetModel.organization_id == org_id)
        .group_by("risk_level")
    )
    risk_distribution = {row[0]: row[1] for row in risk_result}

    return AssetStatistics(
        total_assets=total,
        by_type=by_type,
        by_criticality=by_criticality,
        by_status=by_status,
        with_vulnerabilities=vuln_count or 0,
        risk_distribution=risk_distribution,
    )


@router.get("/{asset_id}", response_model=AssetResponse)
async def get_asset(
    asset_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(AssetModel)
        .options(selectinload(AssetModel.children))
        .where(
            AssetModel.id == asset_id,
            AssetModel.organization_id == current_user.organization_id,
        )
    )
    asset = result.scalar_one_or_none()
    if not asset:
        raise NotFoundError("Asset not found")
    return AssetResponse.model_validate(asset)


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
async def create_asset(
    asset_data: AssetCreate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    if asset_data.parent_id:
        parent_result = await db.execute(
            select(AssetModel).where(
                AssetModel.id == asset_data.parent_id,
                AssetModel.organization_id == current_user.organization_id,
            )
        )
        parent = parent_result.scalar_one_or_none()
        if not parent:
            raise NotFoundError("Parent asset not found")

    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    asset_dict = asset_data.model_dump()
    # Map metadata to asset_metadata for the model
    if "metadata" in asset_dict:
        asset_dict["asset_metadata"] = asset_dict.pop("metadata")

    asset = AssetModel(
        **asset_dict,
        organization_id=current_user.organization_id,
        discovered_at=now,
        last_seen=now,
        created_at=now,
        updated_at=now,
    )
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    # Convert to Pydantic schema to avoid detached instance issues
    return AssetResponse.model_validate(asset)


@router.patch("/{asset_id}", response_model=AssetResponse)
async def update_asset(
    asset_id: UUID,
    asset_update: AssetUpdate,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(AssetModel).where(
            AssetModel.id == asset_id,
            AssetModel.organization_id == current_user.organization_id,
        )
    )
    asset = result.scalar_one_or_none()
    if not asset:
        raise NotFoundError("Asset not found")

    update_data = asset_update.model_dump(exclude_unset=True)
    # Map metadata to asset_metadata for the model
    if "metadata" in update_data:
        update_data["asset_metadata"] = update_data.pop("metadata")

    for field, value in update_data.items():
        setattr(asset, field, value)

    await db.commit()
    await db.refresh(asset)
    return AssetResponse.model_validate(asset)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(AssetModel).where(
            AssetModel.id == asset_id,
            AssetModel.organization_id == current_user.organization_id,
        )
    )
    asset = result.scalar_one_or_none()
    if not asset:
        raise NotFoundError("Asset not found")

    await db.delete(asset)
    await db.commit()


@router.post("/{asset_id}/scan", response_model=AssetScanResponse)
async def trigger_asset_scan(
    asset_id: UUID,
    scan_request: AssetScanRequest,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(AssetModel).where(
            AssetModel.id == asset_id,
            AssetModel.organization_id == current_user.organization_id,
        )
    )
    asset = result.scalar_one_or_none()
    if not asset:
        raise NotFoundError("Asset not found")

    from datetime import datetime
    from uuid import uuid4

    from app.models.scan import Scan, ScanStatus, ScanType

    scan = Scan(
        id=uuid4(),
        asset_id=asset_id,
        organization_id=current_user.organization_id,
        name=f"Scan for {asset.name} ({asset.value})",
        scan_types=scan_request.scan_types,
        targets=[asset.value],
        options={},
        status=ScanStatus.PENDING,
        started_at=datetime.utcnow(),
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(scan)

    asset.scan_status = "running"
    asset.last_scanned = datetime.utcnow()

    await db.commit()
    await db.refresh(scan)

    # Start the scan via Celery
    from app.tasks.osint_scans import run_scan
    run_scan.delay(str(scan.id))

    return AssetScanResponse(
        scan_id=scan.id,
        asset_id=asset_id,
        status=scan.status,
        started_at=scan.started_at,
    )


@router.post("/bulk-import", response_model=AssetBulkImportResponse)
async def bulk_import_assets(
    import_data: AssetBulkImport,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    for idx, asset_data in enumerate(import_data.assets):
        try:
            from datetime import datetime, timezone

            now = datetime.now(timezone.utc)
            asset = AssetModel(
                **asset_data.model_dump(),
                organization_id=current_user.organization_id,
                discovered_at=now,
                last_seen=now,
                created_at=now,
                updated_at=now,
            )
            db.add(asset)
            imported += 1
        except Exception as e:
            failed += 1
            errors.append({"index": idx, "error": str(e)})

    await db.commit()

    return AssetBulkImportResponse(imported=imported, failed=failed, errors=errors)


@router.get("/{asset_id}/vulnerabilities")
async def get_asset_vulnerabilities(
    asset_id: UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    # Verify asset exists and belongs to user's organization
    asset_result = await db.execute(
        select(AssetModel).where(
            AssetModel.id == asset_id,
            AssetModel.organization_id == current_user.organization_id,
        )
    )
    asset = asset_result.scalar_one_or_none()
    if not asset:
        raise NotFoundError("Asset not found")

    query = (
        select(Vulnerability)
        .join(vulnerability_assets)
        .where(vulnerability_assets.c.asset_id == asset_id)
    )

    if severity:
        query = query.where(Vulnerability.severity == severity)
    if status:
        query = query.where(Vulnerability.status == status)

    total_query = select(func.count()).select_from(query.subquery())
    total = await db.scalar(total_query)

    query = (
        query.order_by(
            desc(Vulnerability.cvss_score), desc(Vulnerability.discovered_at)
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    result = await db.execute(query)
    vulnerabilities = result.scalars().all()

    total_pages = (total + page_size - 1) // page_size

    return {
        "vulnerabilities": vulnerabilities,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


@router.get("/{asset_id}/scans")
async def get_asset_scans(
    asset_id: UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    # Verify asset exists and belongs to user's organization
    asset_result = await db.execute(
        select(AssetModel).where(
            AssetModel.id == asset_id,
            AssetModel.organization_id == current_user.organization_id,
        )
    )
    asset = asset_result.scalar_one_or_none()
    if not asset:
        raise NotFoundError("Asset not found")

    query = select(Scan).where(Scan.asset_id == asset_id)

    if status:
        query = query.where(Scan.status == status)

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

    return {
        "scans": scans,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }
