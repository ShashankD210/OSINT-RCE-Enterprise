from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx

from app.core.config import settings


async def fetch_cve_details(cve_id: str) -> Optional[Dict[str, Any]]:
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    headers = {}
    if settings.NVD_API_KEY:
        headers["apiKey"] = settings.NVD_API_KEY

    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            response = await client.get(url, headers=headers)
            response.raise_for_status()
            data = response.json()

            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                return None

            cve = vulnerabilities[0]["cve"]
            metrics = cve.get("metrics", {})

            cvss_score = None
            cvss_vector = None
            severity = "unknown"

            for metric_type in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if metric_type in metrics:
                    cvss_data = metrics[metric_type][0]["cvssData"]
                    cvss_score = cvss_data.get("baseScore")
                    cvss_vector = cvss_data.get("vectorString")
                    severity = cvss_data.get("baseSeverity", "").lower()
                    break

            return {
                "cve_id": cve["id"],
                "title": cve.get("descriptions", [{}])[0].get("value", ""),
                "description": cve.get("descriptions", [{}])[0].get("value", ""),
                "severity": severity,
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "cwe_ids": [
                    w["description"][0]["value"]
                    for w in cve.get("weaknesses", [])
                    if w.get("description")
                ],
                "references": [r["url"] for r in cve.get("references", [])],
                "published_at": datetime.fromisoformat(
                    cve.get("published", "").replace("Z", "+00:00")
                )
                if cve.get("published")
                else None,
                "last_modified": datetime.fromisoformat(
                    cve.get("lastModified", "").replace("Z", "+00:00")
                )
                if cve.get("lastModified")
                else None,
                "exploit_status": "not_available",
                "affected_products": [],
            }
        except Exception:
            return None


async def sync_nvd_cves(
    organization_id: str,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    severity_filter: Optional[List[str]] = None,
    keyword_filter: Optional[str] = None,
) -> Dict[str, Any]:
    import asyncio

    from sqlalchemy import select

    from app.main import async_session_maker
    from app.models.vulnerability import Vulnerability

    params = {"resultsPerPage": 2000}
    if start_date:
        params["pubStartDate"] = start_date
    if end_date:
        params["pubEndDate"] = end_date
    if keyword_filter:
        params["keywordSearch"] = keyword_filter

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    headers = {}
    if settings.NVD_API_KEY:
        headers["apiKey"] = settings.NVD_API_KEY

    synced = 0
    errors = 0

    async with httpx.AsyncClient(timeout=60.0) as client:
        while True:
            try:
                response = await client.get(url, params=params, headers=headers)
                response.raise_for_status()
                data = response.json()
            except Exception as e:
                return {"synced": synced, "errors": errors + 1, "error": str(e)}

            vulnerabilities = data.get("vulnerabilities", [])
            if not vulnerabilities:
                break

            async with async_session_maker() as db:
                for vuln_data in vulnerabilities:
                    try:
                        cve = vuln_data["cve"]
                        cve_id = cve["id"]

                        if severity_filter:
                            cve_severity = "unknown"
                            metrics = cve.get("metrics", {})
                            for metric_type in [
                                "cvssMetricV31",
                                "cvssMetricV30",
                                "cvssMetricV2",
                            ]:
                                if metric_type in metrics:
                                    cve_severity = (
                                        metrics[metric_type][0]["cvssData"]
                                        .get("baseSeverity", "")
                                        .lower()
                                    )
                                    break
                            if cve_severity not in severity_filter:
                                continue

                        existing = await db.execute(
                            select(Vulnerability).where(
                                Vulnerability.cve_id == cve_id,
                                Vulnerability.organization_id == organization_id,
                            )
                        )
                        if existing.scalar_one_or_none():
                            continue

                        metrics = cve.get("metrics", {})
                        cvss_score = None
                        cvss_vector = None
                        severity = "unknown"

                        for metric_type in [
                            "cvssMetricV31",
                            "cvssMetricV30",
                            "cvssMetricV2",
                        ]:
                            if metric_type in metrics:
                                cvss_data = metrics[metric_type][0]["cvssData"]
                                cvss_score = cvss_data.get("baseScore")
                                cvss_vector = cvss_data.get("vectorString")
                                severity = cvss_data.get("baseSeverity", "").lower()
                                break

                        vuln = Vulnerability(
                            cve_id=cve_id,
                            title=cve.get("descriptions", [{}])[0].get("value", "")[
                                :500
                            ],
                            description=cve.get("descriptions", [{}])[0].get(
                                "value", ""
                            ),
                            severity=severity,
                            cvss_score=cvss_score,
                            cvss_vector=cvss_vector,
                            cwe_ids=[
                                w["description"][0]["value"]
                                for w in cve.get("weaknesses", [])
                                if w.get("description")
                            ],
                            references=[r["url"] for r in cve.get("references", [])],
                            published_at=datetime.fromisoformat(
                                cve.get("published", "").replace("Z", "+00:00")
                            )
                            if cve.get("published")
                            else None,
                            organization_id=organization_id,
                        )
                        db.add(vuln)
                        synced += 1
                    except Exception:
                        errors += 1

                await db.commit()

            if "nextStartIndex" in data:
                params["startIndex"] = data["nextStartIndex"]
            else:
                break

            await asyncio.sleep(1)

    return {"synced": synced, "errors": errors}
