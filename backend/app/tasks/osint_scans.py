from datetime import datetime
from typing import Any, Dict, List
from uuid import UUID

from celery import shared_task
from sqlalchemy import select, update
from sqlalchemy.orm import selectinload

from app.main import async_session_maker
from app.models.scan import Scan, ScanStatus, ScanType
from app.services.osint import (detect_technologies, enumerate_subdomains,
                                get_ssl_certificate, scan_ports)


@shared_task(bind=True, max_retries=3, default_retry_delay=30)
def run_scan(self, scan_id: str):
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

            results = {}
            total_types = len(scan.scan_types)

            for i, scan_type in enumerate(scan.scan_types):
                try:
                    if scan_type == ScanType.SUBDOMAIN_ENUMERATION:
                        for target in scan.targets:
                            subdomains = await enumerate_subdomains(target)
                            results.setdefault("subdomains", []).extend(subdomains)

                    elif scan_type == ScanType.PORT_SCAN:
                        ports = scan.options.get("ports")
                        for target in scan.targets:
                            port_results = await scan_ports(target, ports)
                            results.setdefault("ports", []).extend(port_results)

                    elif scan_type == ScanType.SERVICE_DETECTION:
                        pass

                    elif scan_type == ScanType.SSL_CERTIFICATE:
                        for target in scan.targets:
                            ssl_info = await get_ssl_certificate(target)
                            results.setdefault("ssl", []).append(ssl_info)

                    elif scan_type == ScanType.DNS_RECORDS:
                        pass

                    elif scan_type == ScanType.WHOIS:
                        pass

                    elif scan_type == ScanType.TECHNOLOGY_DETECTION:
                        for target in scan.targets:
                            if target.startswith("http"):
                                techs = await detect_technologies(target)
                                results.setdefault("technologies", []).extend(techs)

                    elif scan_type == ScanType.CONTENT_DISCOVERY:
                        pass

                    elif scan_type == ScanType.VULNERABILITY_SCAN:
                        pass

                    elif scan_type == ScanType.THREAT_INTELLIGENCE:
                        pass

                    scan.progress = int(((i + 1) / total_types) * 100)
                    await db.commit()

                except Exception as e:
                    results.setdefault("errors", []).append(
                        {"type": scan_type.value, "error": str(e)}
                    )

            scan.status = ScanStatus.COMPLETED
            scan.completed_at = datetime.utcnow()
            scan.progress = 100
            scan.results = results
            await db.commit()

            return {
                "scan_id": scan_id,
                "status": "completed",
                "results_summary": {
                    k: len(v) if isinstance(v, list) else 1 for k, v in results.items()
                },
            }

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
            .values(
                status=ScanStatus.FAILED, completed_at=datetime.utcnow(), error=error
            )
        )
        await db.commit()
