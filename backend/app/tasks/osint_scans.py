from datetime import datetime
from typing import Any, Dict, List
from uuid import UUID

from celery import shared_task
from sqlalchemy import select, update

import structlog

from app.models.scan import Scan, ScanStatus, ScanType
from app.services.osint import (
    detect_technologies,
    enumerate_subdomains,
    get_ssl_certificate,
    scan_ports,
    query_threat_intelligence,
)
from app.services.vulnerability_scan import scan_vulnerabilities

logger = structlog.get_logger()


@shared_task(bind=True, max_retries=3, default_retry_delay=30)
def run_scan(self, scan_id: str):
    import asyncio

    async def _run():
        # Ensure database is initialized in worker
        from app.db.session import init_db_with_retry  # noqa: F811

        await init_db_with_retry()

        # Re-import after initialization
        from app.db.session import async_session_maker  # noqa: F811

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
                        for target in scan.targets:
                            ports = scan.options.get("ports")
                            port_results = await scan_ports(target, ports)
                            # Enhance with service detection
                            for port_result in port_results:
                                service_info = await _detect_service_version(target, port_result["port"])
                                port_result.update(service_info)
                            results.setdefault("services", []).extend(port_results)

                    elif scan_type == ScanType.SSL_CERTIFICATE:
                        for target in scan.targets:
                            ssl_info = await get_ssl_certificate(target)
                            results.setdefault("ssl", []).append(ssl_info)

                    elif scan_type == ScanType.DNS_RECORDS:
                        for target in scan.targets:
                            dns_records = await _query_dns_records(target)
                            results.setdefault("dns_records", []).extend(dns_records)

                    elif scan_type == ScanType.WHOIS:
                        for target in scan.targets:
                            whois_info = await _query_whois(target)
                            results.setdefault("whois", []).append(whois_info)

                    elif scan_type == ScanType.TECHNOLOGY_DETECTION:
                        for target in scan.targets:
                            if target.startswith("http"):
                                techs = await detect_technologies(target)
                                results.setdefault("technologies", []).extend(techs)

                    elif scan_type == ScanType.CONTENT_DISCOVERY:
                        for target in scan.targets:
                            if target.startswith("http"):
                                content = await _discover_content(target)
                                results.setdefault("content_discovery", []).extend(content)

                    elif scan_type == ScanType.VULNERABILITY_SCAN:
                        for target in scan.targets:
                            vulns = await scan_vulnerabilities(target)
                            results.setdefault("vulnerabilities", []).extend(vulns)

                    elif scan_type == ScanType.THREAT_INTELLIGENCE:
                        for target in scan.targets:
                            intel = await query_threat_intelligence(target)
                            results.setdefault("threat_intelligence", []).extend(intel)

                    scan.progress = int(((i + 1) / total_types) * 100)
                    await db.commit()

                except Exception as e:
                    results.setdefault("errors", []).append({"type": scan_type.value, "error": str(e)})

            scan.status = ScanStatus.COMPLETED
            scan.completed_at = datetime.utcnow()
            scan.progress = 100
            scan.results = results
            await db.commit()

            return {
                "scan_id": scan_id,
                "status": "completed",
                "results_summary": {k: len(v) if isinstance(v, list) else 1 for k, v in results.items()},
            }

    try:
        return asyncio.run(_run())
    except Exception as exc:
        asyncio.run(_mark_failed(scan_id, str(exc)))
        raise self.retry(exc=exc)


async def _mark_failed(scan_id: str, error: str):
    from app.db.session import init_db_with_retry  # noqa: F811

    await init_db_with_retry()

    from app.db.session import async_session_maker  # noqa: F811

    async with async_session_maker() as db:
        await db.execute(
            update(Scan)
            .where(Scan.id == UUID(scan_id))
            .values(status=ScanStatus.FAILED, completed_at=datetime.utcnow(), error=error)
        )
        await db.commit()


async def _detect_service_version(host: str, port: int) -> Dict[str, Any]:
    """Detect service version on an open port."""
    service_info = {
        "version": None,
        "banner": None,
        "ssl_info": None,
    }

    try:
        import asyncio

        # Common service probes
        probes = {
            21: b"HELP\r\n",  # FTP
            22: b"\r\n",  # SSH
            23: b"\r\n",  # Telnet
            25: b"EHLO test\r\n",  # SMTP
            80: b"GET / HTTP/1.0\r\n\r\n",  # HTTP
            110: b"CAPA\r\n",  # POP3
            143: b"CAPABILITY\r\n",  # IMAP
            443: b"GET / HTTP/1.0\r\n\r\n",  # HTTPS
            993: b"CAPABILITY\r\n",  # IMAPS
            995: b"CAPA\r\n",  # POP3S
            3306: b"\x00\x00\x00\x00",  # MySQL
            5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f",  # PostgreSQL
            6379: b"INFO\r\n",  # Redis
            27017: b"\x3a\x00\x00\x00\x00\x00\x00\x00dadmin.$cmd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",  # noqa: E501
        }

        probe = probes.get(port, b"\r\n")

        if port == 443:
            import ssl

            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=context), timeout=5.0)
        else:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5.0)

        writer.write(probe)
        await writer.drain()

        banner = await asyncio.wait_for(reader.read(1024), timeout=3.0)
        writer.close()
        await writer.wait_closed()

        banner_str = banner.decode("utf-8", errors="ignore").strip()
        service_info["banner"] = banner_str[:500]

        # Extract version from banner
        import re

        version_patterns = [
            r"(\d+\.\d+\.\d+)",
            r"(\d+\.\d+)",
            r"version[:\s]+(\d+\.\d+\.\d+)",
            r"version[:\s]+(\d+\.\d+)",
        ]

        for pattern in version_patterns:
            match = re.search(pattern, banner_str, re.IGNORECASE)
            if match:
                service_info["version"] = match.group(1)
                break

        # SSL info for HTTPS
        if port == 443:
            try:
                import ssl
                import socket

                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

                with socket.create_connection((host, 443), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        cipher = ssock.cipher()
                        version = ssock.version()

                        san = []
                        for ext in cert.get("subjectAltName", []):
                            san.append(f"{ext[0]}:{ext[1]}")

                        service_info["ssl_info"] = {
                            "issuer": dict(x[0] for x in cert.get("issuer", [])).get("commonName", ""),
                            "subject": dict(x[0] for x in cert.get("subject", [])).get("commonName", ""),
                            "valid_from": cert.get("notBefore", ""),
                            "valid_to": cert.get("notAfter", ""),
                            "san": san,
                            "cipher": cipher,
                            "tls_version": version,
                        }
            except Exception as e:
                logger.debug("SSL info retrieval failed", host=host, error=str(e))

    except Exception as e:
        logger.debug("Service version detection failed", host=host, port=port, error=str(e))

    return service_info


async def _query_dns_records(domain: str) -> List[Dict[str, Any]]:
    """Query DNS records for a domain."""
    import dns.resolver
    import dns.exception

    records = []
    record_types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]

    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    for record_type in record_types:
        try:
            answers = resolver.resolve(domain, record_type)
            for rdata in answers:
                records.append(
                    {
                        "domain": domain,
                        "type": record_type,
                        "value": str(rdata),
                        "ttl": answers.rrset.ttl if answers.rrset else 0,
                    }
                )
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
            continue
        except Exception as e:
            logger.debug("DNS query failed", domain=domain, record_type=record_type, error=str(e))
            continue

    return records


async def _query_whois(domain: str) -> Dict[str, Any]:
    """Query WHOIS information for a domain."""
    import whois

    try:
        w = whois.whois(domain)
        return {
            "domain": domain,
            "registrar": w.registrar,
            "creation_date": str(w.creation_date) if w.creation_date else None,
            "expiration_date": str(w.expiration_date) if w.expiration_date else None,
            "updated_date": str(w.updated_date) if w.updated_date else None,
            "name_servers": w.name_servers if w.name_servers else [],
            "status": w.status if w.status else [],
            "emails": w.emails if w.emails else [],
            "org": w.org,
            "country": w.country,
        }
    except Exception as e:
        return {
            "domain": domain,
            "error": str(e),
        }


async def _discover_content(url: str) -> List[Dict[str, Any]]:
    """Discover content paths on a web server."""
    import httpx

    paths = [
        "/admin",
        "/administrator",
        "/login",
        "/wp-admin",
        "/wp-login.php",
        "/phpmyadmin",
        "/pma",
        "/mysql",
        "/database",
        "/db",
        "/api",
        "/api/v1",
        "/api/v2",
        "/swagger",
        "/swagger-ui",
        "/docs",
        "/.git",
        "/.git/config",
        "/.env",
        "/.env.example",
        "/.env.production",
        "/config",
        "/config.php",
        "/wp-config.php",
        "/settings.py",
        "/local.py",
        "/backup",
        "/backups",
        "/dump.sql",
        "/database.sql",
        "/test",
        "/testing",
        "/staging",
        "/dev",
        "/development",
        "/robots.txt",
        "/sitemap.xml",
        "/sitemap_index.xml",
        "/server-status",
        "/server-info",
        "/metrics",
        "/health",
        "/actuator",
        "/.well-known/security.txt",
        "/.well-known/change-password",
        "/README.md",
        "/CHANGELOG.md",
        "/LICENSE",
        "/package.json",
        "/composer.json",
        "/requirements.txt",
        "/pom.xml",
    ]

    discovered = []

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            for path in paths:
                try:
                    response = await client.get(url.rstrip("/") + path, timeout=5.0)
                    if response.status_code in [200, 403, 401, 500]:
                        content_preview = response.text[:200] if response.text else ""
                        discovered.append(
                            {
                                "path": path,
                                "status_code": response.status_code,
                                "content_length": len(response.content),
                                "content_type": response.headers.get("Content-Type", ""),
                                "preview": content_preview,
                                "sensitive": response.status_code == 200
                                and any(
                                    keyword in response.text.lower()
                                    for keyword in ["password", "secret", "api_key", "private_key", "token"]
                                ),
                            }
                        )
                except Exception as e:
                    logger.debug("Content discovery request failed", path=path, error=str(e))
                    continue
    except Exception as e:
        logger.debug("Content discovery failed", url=url, error=str(e))

    return discovered
