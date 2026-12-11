import asyncio
import socket
import ssl
from datetime import datetime
from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver
import httpx
import structlog

from app.core.config import settings

logger = structlog.get_logger()


async def enumerate_subdomains(domain: str) -> List[Dict[str, Any]]:
    subdomains = []

    try:
        answers = dns.resolver.resolve(domain, "NS")
        for rdata in answers:
            ns_domain = str(rdata.target).rstrip(".")
            try:
                ns_answers = dns.resolver.resolve(ns_domain, "A")
                for ns_ip in ns_answers:
                    pass
            except Exception as e:
                logger.debug("Failed to resolve NS A record", ns_domain=ns_domain, error=str(e))
    except Exception as e:
        logger.debug("Failed to resolve NS records", domain=domain, error=str(e))

    common_subdomains = [
        "www",
        "mail",
        "ftp",
        "localhost",
        "webmail",
        "smtp",
        "pop",
        "ns1",
        "ns2",
        "dns1",
        "dns2",
        "mx1",
        "mx2",
        "vpn",
        "remote",
        "admin",
        "administrator",
        "test",
        "dev",
        "staging",
        "stage",
        "prod",
        "production",
        "api",
        "app",
        "blog",
        "shop",
        "store",
        "portal",
        "support",
        "help",
        "docs",
        "wiki",
        "git",
        "svn",
        "jenkins",
        "jira",
        "confluence",
        "nexus",
        "artifactory",
        "registry",
        "docker",
        "k8s",
        "kubernetes",
        "rancher",
        "prometheus",
        "grafana",
        "kibana",
        "elasticsearch",
        "logstash",
        "rabbitmq",
        "kafka",
        "redis",
        "mongodb",
        "postgres",
        "mysql",
        "mariadb",
        "mssql",
        "oracle",
    ]

    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 2

    for sub in common_subdomains:
        try:
            fqdn = f"{sub}.{domain}"
            answers = resolver.resolve(fqdn, "A")
            ips = [str(rdata) for rdata in answers]
            subdomains.append(
                {
                    "subdomain": fqdn,
                    "source": "dns_bruteforce",
                    "ip_addresses": ips,
                    "cname": None,
                    "status_code": None,
                    "title": None,
                    "technologies": [],
                    "discovered_at": datetime.utcnow().isoformat(),
                }
            )
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
            continue
        except Exception as e:
            logger.debug("Subdomain enumeration failed", fqdn=fqdn, error=str(e))
            continue

    return subdomains


async def scan_ports(target: str, ports: Optional[List[int]] = None) -> List[Dict[str, Any]]:
    if ports is None:
        ports = [
            21,
            22,
            23,
            25,
            53,
            80,
            110,
            111,
            135,
            139,
            143,
            443,
            445,
            993,
            995,
            1723,
            3306,
            3389,
            5432,
            5900,
            6379,
            8080,
            8443,
            27017,
        ]

    results = []

    async def scan_port(port: int):
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(target, port), timeout=3.0)
            writer.close()
            await writer.wait_closed()

            service = socket.getservbyport(port) if port < 1024 else "unknown"

            results.append(
                {
                    "ip": target,
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": service,
                    "version": None,
                    "banner": None,
                    "ssl_info": None,
                            }
                        )
        except Exception as e:
            logger.debug("Shodan result processing failed", error=str(e))

    tasks = [scan_port(port) for port in ports]
    await asyncio.gather(*tasks)

    return results


async def get_ssl_certificate(domain: str) -> Dict[str, Any]:
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

        san = []
        for ext in cert.get("subjectAltName", []):
            san.append(f"{ext[0]}:{ext[1]}")

        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))

        return {
            "domain": domain,
            "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
            "subject": subject.get("commonName", ""),
            "valid_from": cert.get("notBefore", ""),
            "valid_to": cert.get("notAfter", ""),
            "san": san,
            "fingerprint": ssock.getpeercert(binary_form=True).hex() if hasattr(ssock, "getpeercert") else "",
            "grade": None,
            "issues": [],
            "cipher": cipher,
            "tls_version": version,
        }
    except Exception as e:
        return {
            "domain": domain,
            "error": str(e),
            "issuer": "",
            "subject": "",
            "valid_from": "",
            "valid_to": "",
            "san": [],
            "fingerprint": "",
            "grade": None,
            "issues": [str(e)],
        }


async def query_threat_intelligence(
    query: str, sources: Optional[List[str]] = None, limit: int = 100
) -> List[Dict[str, Any]]:
    results = []

    if not sources:
        sources = ["shodan", "virustotal"]

    if "shodan" in sources and settings.SHODAN_API_KEY:
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(
                    "https://api.shodan.io/shodan/host/search",
                    params={
                        "key": settings.SHODAN_API_KEY,
                        "query": query,
                        "limit": limit,
                    },
                )
                if response.status_code == 200:
                    data = response.json()
                    for match in data.get("matches", []):
                        results.append(
                            {
                                "indicator": match.get("ip_str", ""),
                                "type": "ip",
                                "source": "shodan",
                                "tags": match.get("tags", []),
                                "confidence": 80,
                                "first_seen": match.get("timestamp", ""),
                                "last_seen": match.get("timestamp", ""),
                                "description": match.get("data", "")[:500],
                                "context": {
                                    "port": match.get("port"),
                                    "org": match.get("org"),
                                    "os": match.get("os"),
                                    "hostnames": match.get("hostnames", []),
                                },
                            }
                        )
        except Exception as e:
            logger.debug("Shodan result processing failed", error=str(e))

    if "virustotal" in sources and settings.VIRUSTOTAL_API_KEY:
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                headers = {"x-apikey": settings.VIRUSTOTAL_API_KEY}
                response = await client.get(
                    "https://www.virustotal.com/api/v3/intelligence/search",
                    params={"query": query, "limit": limit},
                    headers=headers,
                )
                if response.status_code == 200:
                    data = response.json()
                    for item in data.get("data", []):
                        results.append(
                            {
                                "indicator": item.get("id", ""),
                                "type": item.get("type", ""),
                                "source": "virustotal",
                                "tags": [],
                                "confidence": 90,
                                "first_seen": "",
                                "last_seen": "",
                                "description": "",
                                "context": item.get("attributes", {}),
                            }
                        )
        except Exception as e:
            logger.debug("VirusTotal result processing failed", error=str(e))

    return results[:limit]


async def detect_technologies(url: str) -> List[Dict[str, Any]]:
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            response = await client.get(url)
            headers = response.headers
            content = response.text

        technologies = []

        server = headers.get("Server", "")
        if server:
            technologies.append(
                {
                    "name": "Web Server",
                    "version": server,
                    "categories": ["web-server"],
                    "confidence": 100,
                }
            )

        powered_by = headers.get("X-Powered-By", "")
        if powered_by:
            technologies.append(
                {
                    "name": "X-Powered-By",
                    "version": powered_by,
                    "categories": ["framework"],
                    "confidence": 100,
                }
            )

        tech_patterns = {
            "WordPress": ["wp-content", "wp-includes"],
            "React": ["react", "react-dom"],
            "Vue.js": ["vue.js", "vue.min.js"],
            "Angular": ["angular", "ng-"],
            "Django": ["csrfmiddlewaretoken"],
            "Laravel": ["laravel_session"],
            "Express": ["express"],
            "Nginx": ["nginx"],
            "Apache": ["apache"],
            "Cloudflare": ["cloudflare"],
        }

        for tech, patterns in tech_patterns.items():
            for pattern in patterns:
                if pattern.lower() in content.lower() or pattern.lower() in server.lower():
                    technologies.append(
                        {
                            "name": tech,
                            "version": None,
                            "categories": ["cms" if tech == "WordPress" else "framework"],
                            "confidence": 80,
                        }
                    )
                    break

        return technologies
    except Exception:
        return []
