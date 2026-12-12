from datetime import datetime
from uuid import UUID

from celery import shared_task
from sqlalchemy import select, update

from app.db.session import async_session_maker
from app.models.scan import Scan, ScanStatus
from app.services.bbp_rce_scanner import scan_target_for_rce
from app.services.environment_scanner import EnvironmentScanner, EnvironmentScanTarget


# =============================================================================
# Environment Scan Task
# =============================================================================

@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def run_environment_scan(self, scan_id: str):
    import asyncio

    async def _run():
        async with async_session_maker() as db:
            result = await db.execute(select(Scan).where(Scan.id == UUID(scan_id)))
            scan = result.scalar_one_or_none()
            if not scan:
                return {"error": "Scan not found"}

            scan.status = ScanStatus.RUNNING
            scan.started_at = datetime.utcnow()
            scan.progress = 0
            await db.commit()

            targets = scan.targets
            output_formats = scan.options.get("output_formats", ["json", "html", "pdf"])
            include_remediation = scan.options.get("include_remediation", True)

            scanner = EnvironmentScanner()
            total_targets = len(targets)

            try:
                all_findings = []
                for i, target in enumerate(targets):
                    scan.progress = int((i / total_targets) * 50)  # 50% for scanning
                    await db.commit()

                    findings = await scanner.scan_target_comprehensive(target, "auto")
                    all_findings.extend(findings)

                # Generate reports
                scan.progress = 75
                await db.commit()

                scan_result = await scanner.scan_multiple_targets(
                    [EnvironmentScanTarget(target=t, target_type="auto") for t in targets]
                )
                # Merge findings from both scans
                all_findings.extend([f for f in scan_result.findings if f.id not in [x.id for x in all_findings]])

                reports = scanner.generate_all_reports(scan_result)

                scan.status = ScanStatus.COMPLETED
                scan.completed_at = datetime.utcnow()
                scan.progress = 100
                scan.results = {
                    "environment_findings": [f.__dict__ for f in all_findings],
                    "scan_type": "environment",
                    "targets": targets,
                    "reports": reports,
                    "output_formats": output_formats,
                }
                await db.commit()

                return {
                    "scan_id": scan_id,
                    "status": "completed",
                    "targets_scanned": len(targets),
                    "findings_count": len(all_findings),
                    "critical_count": sum(1 for f in all_findings if f.severity == "critical"),
                    "high_count": sum(1 for f in all_findings if f.severity == "high"),
                    "reports": reports,
                }

            except Exception as e:
                scan.status = ScanStatus.FAILED
                scan.completed_at = datetime.utcnow()
                scan.error = str(e)
                await db.commit()
                raise

    try:
        return asyncio.run(_run())
    except Exception as exc:
        asyncio.run(_mark_failed(scan_id, str(exc)))
        raise self.retry(exc=exc)


async def _mark_failed(scan_id: str, error: str):
    async with async_session_maker() as db:
        await db.execute(
            update(Scan)
            .where(Scan.id == UUID(scan_id))
            .values(status=ScanStatus.FAILED, completed_at=datetime.utcnow(), error=error)
        )
        await db.commit()


# =============================================================================
# Existing RCE Scan Tasks
# =============================================================================


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def run_rce_scan(self, scan_id: str):
    import asyncio

    async def _run():
        async with async_session_maker() as db:
            result = await db.execute(select(Scan).where(Scan.id == UUID(scan_id)))
            scan = result.scalar_one_or_none()
            if not scan:
                return {"error": "Scan not found"}

            scan.status = ScanStatus.RUNNING
            scan.started_at = datetime.utcnow()
            scan.progress = 0
            await db.commit()

            target = scan.targets[0] if scan.targets else ""
            target_type = scan.options.get("target_type", "auto")

            try:
                findings = await scan_target_for_rce(target, target_type)

                scan.status = ScanStatus.COMPLETED
                scan.completed_at = datetime.utcnow()
                scan.progress = 100
                scan.results = {
                    "rce_findings": findings,
                    "scan_type": "rce",
                    "target": target,
                    "target_type": target_type,
                }
                await db.commit()

                return {
                    "scan_id": scan_id,
                    "status": "completed",
                    "findings_count": len(findings),
                    "critical_count": sum(1 for f in findings if f.get("severity") == "critical"),
                    "high_count": sum(1 for f in findings if f.get("severity") == "high"),
                }

            except Exception as e:
                scan.status = ScanStatus.FAILED
                scan.completed_at = datetime.utcnow()
                scan.error = str(e)
                await db.commit()
                raise

    try:
        return asyncio.run(_run())
    except Exception as exc:
        asyncio.run(_mark_failed(scan_id, str(exc)))
        raise self.retry(exc=exc)


@shared_task(bind=True, max_retries=2, default_retry_delay=120)
def run_bbp_rce_scan(self, scan_id: str):
    import asyncio

    async def _run():
        async with async_session_maker() as db:
            result = await db.execute(select(Scan).where(Scan.id == UUID(scan_id)))
            scan = result.scalar_one_or_none()
            if not scan:
                return {"error": "Scan not found"}

            scan.status = ScanStatus.RUNNING
            scan.started_at = datetime.utcnow()
            scan.progress = 0
            await db.commit()

            platform = scan.options.get("platform")
            handle = scan.options.get("handle")
            program_name = scan.options.get("program_name")
            targets = scan.targets

            all_findings = []
            total_targets = len(targets)

            try:
                for i, target in enumerate(targets):
                    scan.progress = int((i / total_targets) * 100)
                    await db.commit()

                    findings = await scan_target_for_rce(target, "auto")
                    for f in findings:
                        f["target"] = f"{program_name} - {target}"
                    all_findings.extend(findings)

                scan.status = ScanStatus.COMPLETED
                scan.completed_at = datetime.utcnow()
                scan.progress = 100
                scan.results = {
                    "rce_findings": all_findings,
                    "scan_type": "bbp_rce",
                    "platform": platform,
                    "handle": handle,
                    "program_name": program_name,
                    "targets_scanned": targets,
                }
                await db.commit()

                return {
                    "scan_id": scan_id,
                    "status": "completed",
                    "program": program_name,
                    "targets_scanned": len(targets),
                    "findings_count": len(all_findings),
                    "critical_count": sum(
                        1 for f in all_findings if f.get("severity") == "critical"
                    ),
                    "high_count": sum(
                        1 for f in all_findings if f.get("severity") == "high"
                    ),
                }

            except Exception as e:
                scan.status = ScanStatus.FAILED
                scan.completed_at = datetime.utcnow()
                scan.error = str(e)
                await db.commit()
                raise

    try:
        return asyncio.run(_run())
    except Exception as exc:
        asyncio.run(_mark_failed(scan_id, str(exc)))
        raise self.retry(exc=exc)


async def _mark_failed(scan_id: str, error: str):
    async with async_session_maker() as db:
        await db.execute(
            update(Scan)
            .where(Scan.id == UUID(scan_id))
            .values(status=ScanStatus.FAILED, completed_at=datetime.utcnow(), error=error)
        )
        await db.commit()
