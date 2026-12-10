from datetime import datetime
from typing import List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, Query, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.auth import get_current_active_user
from app.core.exceptions import NotFoundError, ValidationError
from app.db.session import get_db
from app.models.scan import Scan, ScanStatus, ScanType
from app.models.user import User
from app.schemas.rce_scanner import (BBPProgramsResponse, RCEFinding,
                                     RCEScanHistoryItem, RCEScanRequest,
                                     RCEScanResponse)

router = APIRouter()


@router.post(
    "/scan", response_model=RCEScanResponse, status_code=status.HTTP_202_ACCEPTED
)
async def start_rce_scan(
    scan_request: RCEScanRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.bbp_rce_scanner import scan_target_for_rce
    from app.tasks.rce_scan_tasks import run_rce_scan

    scan = Scan(
        id=uuid4(),
        organization_id=current_user.organization_id,
        name=f"RCE Scan - {scan_request.target}",
        scan_types=[ScanType.VULNERABILITY_SCAN],
        targets=[scan_request.target],
        options={
            "rce_scan": True,
            "target_type": scan_request.target_type.value,
            "deep_scan": scan_request.deep_scan,
            "check_known_cves": scan_request.check_known_cves,
            "check_bbp_programs": scan_request.check_bbp_programs,
        },
        status=ScanStatus.PENDING,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    task = run_rce_scan.delay(str(scan.id))

    return RCEScanResponse(
        scan_id=scan.id,
        target=scan_request.target,
        target_type=scan_request.target_type.value,
        status="pending",
        findings=[],
        total_findings=0,
        critical_findings=0,
        high_findings=0,
        started_at=datetime.utcnow(),
    )


@router.get("/scan/{scan_id}", response_model=RCEScanResponse)
async def get_rce_scan_result(
    scan_id: UUID,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Scan).where(
            Scan.id == scan_id, Scan.organization_id == current_user.organization_id
        )
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise NotFoundError("Scan not found")

    findings = []
    if scan.results and "rce_findings" in scan.results:
        for f in scan.results["rce_findings"]:
            findings.append(RCEFinding(**f))

    critical = sum(1 for f in findings if f.severity == "critical")
    high = sum(1 for f in findings if f.severity == "high")

    return RCEScanResponse(
        scan_id=scan.id,
        target=scan.targets[0] if scan.targets else "",
        target_type=scan.options.get("target_type", "auto"),
        status=scan.status,
        findings=findings,
        total_findings=len(findings),
        critical_findings=critical,
        high_findings=high,
        started_at=scan.started_at or datetime.utcnow(),
        completed_at=scan.completed_at,
    )


@router.get("/scan/{scan_id}/findings", response_model=List[RCEFinding])
async def get_rce_scan_findings(
    scan_id: UUID,
    severity: Optional[str] = Query(None),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Scan).where(
            Scan.id == scan_id, Scan.organization_id == current_user.organization_id
        )
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise NotFoundError("Scan not found")

    findings = []
    if scan.results and "rce_findings" in scan.results:
        for f in scan.results["rce_findings"]:
            if severity is None or f.get("severity") == severity:
                findings.append(RCEFinding(**f))

    return findings


@router.get("/bbp/programs", response_model=BBPProgramsResponse)
async def get_rce_relevant_bbp_programs(
    platform: Optional[str] = Query(None),
    keyword: Optional[str] = Query(None),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.bbp_rce_scanner import fetch_rce_relevant_bbp_programs

    programs = await fetch_rce_relevant_bbp_programs(keyword=keyword)

    if platform:
        programs = [p for p in programs if p["platform"].lower() == platform.lower()]

    return BBPProgramsResponse(
        programs=programs,
        total=len(programs),
        rce_relevant_count=len([p for p in programs if p.get("rce_relevant")]),
    )


@router.get("/bbp/programs/{platform}/{handle}", response_model=dict)
async def get_bbp_program_details(
    platform: str,
    handle: str,
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.bbp_rce_scanner import BBPRCEScanner

    scanner = BBPRCEScanner()
    programs = await scanner.fetch_bbp_programs(platform=platform, keyword=handle)

    for p in programs:
        if p.handle == handle:
            return {
                "platform": p.platform,
                "program_name": p.program_name,
                "handle": p.handle,
                "url": p.url,
                "scope": p.scope,
                "out_of_scope": p.out_of_scope,
                "rewards": p.rewards,
                "rce_relevant": p.rce_relevant,
                "rce_scope": [
                    s
                    for s in p.scope
                    if any(
                        kw in s.lower()
                        for kw in [
                            "java",
                            "spring",
                            "tomcat",
                            "php",
                            "wordpress",
                            "drupal",
                            "joomla",
                            "python",
                            "django",
                            "node",
                            "jenkins",
                            "gitlab",
                            "jira",
                            "confluence",
                            "log4j",
                            "struts",
                            "shiro",
                            "fastjson",
                            "jackson",
                        ]
                    )
                ],
            }

    raise NotFoundError("Program not found")


@router.post("/bbp/scan-program/{platform}/{handle}", response_model=RCEScanResponse)
async def scan_bbp_program_for_rce(
    platform: str,
    handle: str,
    background_tasks: BackgroundTasks,
    deep_scan: bool = Query(False),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.bbp_rce_scanner import BBPRCEScanner
    from app.tasks.rce_scan_tasks import run_bbp_rce_scan

    scanner = BBPRCEScanner()
    programs = await scanner.fetch_bbp_programs(platform=platform, keyword=handle)

    program = None
    for p in programs:
        if p.handle == handle:
            program = p
            break

    if not program:
        raise NotFoundError("Program not found")

    scan = Scan(
        id=uuid4(),
        organization_id=current_user.organization_id,
        name=f"BBP RCE Scan - {program.program_name} ({platform})",
        scan_types=[ScanType.VULNERABILITY_SCAN],
        targets=program.scope,
        options={
            "rce_scan": True,
            "bbp_scan": True,
            "platform": platform,
            "handle": handle,
            "program_name": program.program_name,
            "deep_scan": deep_scan,
        },
        status=ScanStatus.PENDING,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    task = run_bbp_rce_scan.delay(str(scan.id))

    return RCEScanResponse(
        scan_id=scan.id,
        target=program.program_name,
        target_type="bbp_program",
        status="pending",
        findings=[],
        total_findings=0,
        critical_findings=0,
        high_findings=0,
        started_at=datetime.utcnow(),
    )


@router.get("/history", response_model=List[RCEScanHistoryItem])
async def get_rce_scan_history(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Scan)
        .where(
            Scan.organization_id == current_user.organization_id,
            Scan.options.op("->>")("rce_scan") == "true",
        )
        .order_by(desc(Scan.created_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    scans = result.scalars().all()

    history = []
    for scan in scans:
        findings = scan.results.get("rce_findings", []) if scan.results else []
        critical = sum(1 for f in findings if f.get("severity") == "critical")
        high = sum(1 for f in findings if f.get("severity") == "high")
        history.append(
            RCEScanHistoryItem(
                scan_id=scan.id,
                target=scan.targets[0] if scan.targets else "",
                target_type=scan.options.get("target_type", "auto"),
                status=scan.status,
                findings_count=len(findings),
                critical_count=critical,
                high_count=high,
                created_at=scan.created_at,
            )
        )

    return history


@router.get("/cve/rce-list")
async def get_known_rce_cves(
    min_cvss: float = Query(7.0, ge=0, le=10),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_active_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services.nvd import fetch_cve_details

    known_rce_cves = [
        "CVE-2021-44228",
        "CVE-2021-45046",
        "CVE-2021-45105",
        "CVE-2021-44832",
        "CVE-2022-22965",
        "CVE-2022-22963",
        "CVE-2022-26134",
        "CVE-2021-26084",
        "CVE-2019-11581",
        "CVE-2024-23897",
        "CVE-2021-22205",
        "CVE-2017-5638",
        "CVE-2012-1823",
        "CVE-2020-1472",
        "CVE-2021-34527",
        "CVE-2021-36934",
        "CVE-2022-30190",
        "CVE-2023-23397",
        "CVE-2023-4863",
        "CVE-2023-3519",
        "CVE-2024-21413",
        "CVE-2024-3094",
        "CVE-2024-4577",
        "CVE-2024-5693",
    ]

    cve_list = []
    for cve_id in known_rce_cves[:limit]:
        cve_data = await fetch_cve_details(cve_id)
        if cve_data and cve_data.get("cvss_score", 0) >= min_cvss:
            cve_list.append(
                {
                    "cve_id": cve_data.get("cve_id"),
                    "title": cve_data.get("title"),
                    "severity": cve_data.get("severity"),
                    "cvss_score": cve_data.get("cvss_score"),
                    "cvss_vector": cve_data.get("cvss_vector"),
                    "description": cve_data.get("description", "")[:500],
                    "published_at": cve_data.get("published_at"),
                    "exploit_status": cve_data.get("exploit_status"),
                    "references": cve_data.get("references", [])[:5],
                }
            )

    return {"cves": cve_list, "total": len(cve_list)}
