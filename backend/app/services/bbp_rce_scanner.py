import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx
import structlog

from app.core.config import settings

logger = structlog.get_logger()


@dataclass
class BBPProgram:
    platform: str
    program_name: str
    handle: str
    url: str
    scope: List[str]
    out_of_scope: List[str]
    rewards: Dict[str, Any]
    rce_relevant: bool


@dataclass
class RCEFinding:
    target: str
    target_type: str
    vulnerability_type: str
    cve_id: Optional[str]
    severity: str
    cvss_score: float
    description: str
    evidence: Dict[str, Any]
    exploit_available: bool
    exploit_url: Optional[str]
    remediation: str
    references: List[str]
    discovered_at: datetime


class BBPRCEScanner:
    """
    Passive RCE Vulnerability Scanner
    
    This scanner performs PASSIVE detection only - no active exploit payloads are sent.
    It detects potential RCE vulnerabilities through:
    - Technology fingerprinting and version detection
    - Security header analysis
    - Known CVE matching based on detected technologies
    - Exposed service enumeration (network scanning)
    - SSL/TLS configuration analysis
    
    Active exploitation is NOT performed. All findings are based on passive observation.
    """

    def __init__(self):
        self.platforms = {
            "hackerone": "https://hackerone.com",
            "bugcrowd": "https://bugcrowd.com",
            "intigriti": "https://intigriti.com",
            "yeswehack": "https://yeswehack.com",
            "hackenproof": "https://hackenproof.com",
        }
        self.rce_keywords = [
            "rce",
            "remote code execution",
            "code execution",
            "command injection",
            "arbitrary code execution",
            "shell injection",
            "code injection",
            "deserialization",
            "unsafe deserialization",
            "object injection",
            "template injection",
            "ssti",
            "server-side template injection",
            "el injection",
            "expression language injection",
            "spel injection",
            "groovy injection",
            "ognl injection",
            "mvel injection",
            "jndi injection",
            "ldap injection",
            "log4j",
            "log4shell",
            "spring4shell",
            "spring cloud",
            "proxyShell",
            "proxyLogon",
            "eternalBlue",
            "blueKeep",
            "zerologon",
            "printNightmare",
            "petitPotam",
            "noPac",
            "shadowCoerce",
            "dfscCoerce",
        ]
        self.rce_cve_patterns = [
            r"CVE-\d{4}-\d{4,}",
        ]

        # Technology-to-CVE mapping for passive detection
        self.tech_cve_map = {
            "log4j": [
                "CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105", "CVE-2021-44832"
            ],
            "spring": [
                "CVE-2022-22965", "CVE-2022-22963"
            ],
            "jenkins": [
                "CVE-2024-23897", "CVE-2024-23898"
            ],
            "gitlab": [
                "CVE-2021-22205", "CVE-2023-7028"
            ],
            "confluence": [
                "CVE-2022-26134", "CVE-2021-26084", "CVE-2023-22515"
            ],
            "jira": [
                "CVE-2019-11581", "CVE-2023-22515"
            ],
            "wordpress": [
                "CVE-2023-40000", "CVE-2023-34261"
            ],
            "drupal": [
                "CVE-2023-26799", "CVE-2022-28948"
            ],
            "joomla": [
                "CVE-2023-23752", "CVE-2022-28459"
            ],
            "apache": [
                "CVE-2023-31122", "CVE-2022-31813", "CVE-2021-41773"
            ],
            "nginx": [
                "CVE-2023-44487", "CVE-2022-41741"
            ],
            "tomcat": [
                "CVE-2023-44487", "CVE-2022-41741"
            ],
            "php": [
                "CVE-2023-3824", "CVE-2023-0567"
            ],
            "openssl": [
                "CVE-2023-0286", "CVE-2023-0215", "CVE-2022-3786", "CVE-2022-3602"
            ],
        }

    async def fetch_bbp_programs(self, platform: str = None, keyword: str = None) -> List[BBPProgram]:
        programs = []

        if platform and platform.lower() in self.platforms:
            platforms_to_search = [platform.lower()]
        else:
            platforms_to_search = list(self.platforms.keys())

        for p in platforms_to_search:
            try:
                if p == "hackerone":
                    programs.extend(await self._fetch_hackerone_programs(keyword))
                elif p == "bugcrowd":
                    programs.extend(await self._fetch_bugcrowd_programs(keyword))
                elif p == "intigriti":
                    programs.extend(await self._fetch_intigriti_programs(keyword))
            except Exception as e:
                logger.warning("Error fetching BBP programs", platform=p, error=str(e))

        return programs

    async def _fetch_hackerone_programs(self, keyword: str = None) -> List[BBPProgram]:
        programs = []
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                url = "https://hackerone.com/programs/search"
                params = {"sort": "published_at", "direction": "desc"}
                if keyword:
                    params["query"] = keyword

                response = await client.get(url, params=params)
                if response.status_code == 200:
                    data = response.json()
                    for program in data.get("data", []):
                        attrs = program.get("attributes", {})
                        scope = []
                        for asset in attrs.get("structured_scope", []):
                            if asset.get("eligible_for_bounty") and asset.get("asset_type") in ["URL", "WILDCARD"]:
                                scope.append(asset.get("asset_identifier", ""))

                        programs.append(
                            BBPProgram(
                                platform="hackerone",
                                program_name=attrs.get("name", ""),
                                handle=attrs.get("handle", ""),
                                url=f"https://hackerone.com/{attrs.get('handle', '')}",
                                scope=scope,
                                out_of_scope=[],
                                rewards={},
                                rce_relevant=self._check_rce_relevance(attrs.get("name", ""), scope),
                            )
                        )
        except Exception as e:
            logger.warning("HackerOne fetch error", error=str(e))

        return programs

    async def _fetch_bugcrowd_programs(self, keyword: str = None) -> List[BBPProgram]:
        programs = []
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                url = "https://bugcrowd.com/programs.json"
                params = {"sort[]": "promoted-desc"}
                if keyword:
                    params["search"] = keyword

                response = await client.get(url, params=params)
                if response.status_code == 200:
                    data = response.json()
                    for program in data.get("programs", []):
                        scope = []
                        for target in program.get("targets", []):
                            if target.get("in_scope") and target.get("target_type") in [
                                "Website",
                                "API",
                                "Wildcard",
                            ]:
                                scope.append(target.get("target_url", ""))

                        programs.append(
                            BBPProgram(
                                platform="bugcrowd",
                                program_name=program.get("name", ""),
                                handle=program.get("handle", ""),
                                url=f"https://bugcrowd.com/{program.get('handle', '')}",
                                scope=scope,
                                out_of_scope=[],
                                rewards={},
                                rce_relevant=self._check_rce_relevance(program.get("name", ""), scope),
                            )
                        )
        except Exception as e:
            logger.warning("Bugcrowd fetch error", error=str(e))

        return programs

    async def _fetch_intigriti_programs(self, keyword: str = None) -> List[BBPProgram]:
        programs = []
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                url = "https://api.intigriti.com/external/researcher/v1/programs"
                params = {"page": 1, "size": 50}
                headers = {}
                if settings.INTIGRITI_API_KEY:
                    headers["Authorization"] = f"Bearer {settings.INTIGRITI_API_KEY}"

                response = await client.get(url, params=params, headers=headers)
                if response.status_code == 200:
                    data = response.json()
                    for program in data.get("records", []):
                        scope = []
                        for target in program.get("scope", []):
                            if target.get("type") in ["url", "wildcard"] and target.get("max_severity") in [
                                "critical",
                                "high",
                            ]:
                                scope.append(target.get("endpoint", ""))

                        programs.append(
                            BBPProgram(
                                platform="intigriti",
                                program_name=program.get("name", ""),
                                handle=program.get("handle", ""),
                                url=f"https://app.intigriti.com/programs/{program.get('handle', '')}",
                                scope=scope,
                                out_of_scope=[],
                                rewards={},
                                rce_relevant=self._check_rce_relevance(program.get("name", ""), scope),
                            )
                        )
        except Exception as e:
            logger.warning("Intigriti fetch error", error=str(e))

        return programs

    def _check_rce_relevance(self, program_name: str, scope: List[str]) -> bool:
        name_lower = program_name.lower()
        rce_indicators = [
            "java", "spring", "tomcat", "weblogic", "websphere", "jboss",
            "php", "laravel", "symfony", "wordpress", "drupal", "joomla",
            "python", "django", "flask", "fastapi",
            "node", "express", "ruby", "rails", "go", "golang", "rust",
            ".net", "asp.net", "iis", "apache", "nginx",
            "docker", "kubernetes", "jenkins", "gitlab", "github",
            "jira", "confluence", "sharepoint", "exchange", "outlook", "office",
            "adobe", "coldfusion", "log4j", "log4shell", "struts",
            "shiro", "fastjson", "jackson", "hessian", "kryo", "xstream", "snakeyaml",
        ]

        for indicator in rce_indicators:
            if indicator in name_lower:
                return True

        for target in scope:
            target_lower = target.lower()
            for indicator in rce_indicators:
                if indicator in target_lower:
                    return True

        return False

    async def scan_target_for_rce(self, target: str, target_type: str = "auto") -> List[RCEFinding]:
        """
        Passive RCE vulnerability scan - NO active exploitation.
        
        Performs:
        1. Technology fingerprinting (passive)
        2. Security header analysis
        3. CVE matching based on detected technologies
        4. Exposed service enumeration (network scan)
        5. SSL/TLS configuration analysis
        6. Known RCE CVE database matching
        """
        findings = []

        if target_type == "auto":
            target_type = self._detect_target_type(target)

        if target_type in ["url", "domain"]:
            findings.extend(await self._scan_web_target_passive(target))
        elif target_type in ["ip", "cidr"]:
            findings.extend(await self._scan_network_target(target))

        findings.extend(await self._check_known_rce_cves_passive(target))

        return findings

    def _detect_target_type(self, target: str) -> str:
        if re.match(r"^https?://", target):
            return "url"
        elif re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(/\d{1,2})?$", target):
            return "ip"
        elif re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", target):
            return "domain"
        return "unknown"

    async def _scan_web_target_passive(self, target: str) -> List[RCEFinding]:
        """Passive web target scanning - no exploit payloads sent."""
        findings = []
        url = target if target.startswith("http") else f"https://{target}"

        try:
            async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
                response = await client.get(url)
                headers = response.headers
                body = response.text

                # 1. Technology detection with version
                technologies = await self._detect_technologies_with_version(headers, body, url)
                
                # 2. CVE matching based on detected technologies
                tech_findings = await self._match_cves_by_technology(technologies, url)
                findings.extend(tech_findings)

                # 3. Security header analysis
                header_findings = self._analyze_security_headers(headers, url)
                findings.extend(header_findings)

                # 4. Information disclosure checks
                info_findings = self._check_information_disclosure(headers, body, url)
                findings.extend(info_findings)

                # 5. SSL/TLS analysis (for HTTPS)
                if url.startswith("https"):
                    ssl_findings = await self._check_ssl_tls_passive(url)
                    findings.extend(ssl_findings)

        except Exception as e:
            logger.warning("Passive web scan error", target=target, error=str(e))

        return findings

    async def _detect_technologies_with_version(self, headers: Dict, body: str, url: str) -> List[Dict[str, Any]]:
        """Detect technologies with version information from headers and body."""
        technologies = []

        # Server header
        server = headers.get("Server", "")
        if server:
            technologies.append({
                "name": "Web Server",
                "version": self._extract_version(server),
                "raw": server,
                "categories": ["web-server"],
                "confidence": 100,
            })

        # X-Powered-By
        powered_by = headers.get("X-Powered-By", "")
        if powered_by:
            technologies.append({
                "name": "X-Powered-By",
                "version": self._extract_version(powered_by),
                "raw": powered_by,
                "categories": ["framework"],
                "confidence": 100,
            })

        # Technology patterns with version extraction
        tech_patterns = {
            "WordPress": {
                "patterns": ["wp-content", "wp-includes", "wp-json"],
                "version_regex": r"wp-includes\/js\/wp-emoji-release\.min\.js\?ver=([\d\.]+)",
                "categories": ["cms"],
            },
            "React": {"patterns": ["react", "react-dom", "_react"], "version_regex": r"react[./-]([\d\.]+)", "categories": ["framework"]},
            "Vue.js": {"patterns": ["vue.js", "vue.min.js", "vue.runtime"], "version_regex": r"vue[./-]([\d\.]+)", "categories": ["framework"]},
            "Angular": {"patterns": ["angular", "ng-", "ng.version"], "version_regex": r"angular[./-]([\d\.]+)", "categories": ["framework"]},
            "Django": {"patterns": ["csrfmiddlewaretoken", "django"], "version_regex": r"Django/([\d\.]+)", "categories": ["framework"]},
            "Laravel": {"patterns": ["laravel_session", "laravel_token"], "version_regex": r"Laravel/([\d\.]+)", "categories": ["framework"]},
            "Express": {"patterns": ["express"], "version_regex": r"Express/([\d\.]+)", "categories": ["framework"]},
            "Nginx": {"patterns": ["nginx"], "version_regex": r"nginx/([\d\.]+)", "categories": ["web-server"]},
            "Apache": {"patterns": ["apache"], "version_regex": r"Apache/([\d\.]+)", "categories": ["web-server"]},
            "PHP": {"patterns": ["php", "X-Powered-By: PHP"], "version_regex": r"PHP/([\d\.]+)", "categories": ["language"]},
            "jQuery": {"patterns": ["jquery"], "version_regex": r"jquery[./-]([\d\.]+)", "categories": ["library"]},
            "Bootstrap": {"patterns": ["bootstrap"], "version_regex": r"bootstrap[./-]([\d\.]+)", "categories": ["framework"]},
            "OpenSSL": {"patterns": ["openssl"], "version_regex": r"OpenSSL/([\d\.]+)", "categories": ["crypto"]},
        }

        for tech, info in tech_patterns.items():
            for pattern in info["patterns"]:
                if pattern.lower() in body.lower() or pattern.lower() in server.lower():
                    version = None
                    if "version_regex" in info:
                        match = re.search(info["version_regex"], body + " " + server)
                        if match:
                            version = match.group(1)

                    technologies.append({
                        "name": tech,
                        "version": version,
                        "categories": info["categories"],
                        "confidence": 80,
                    })
                    break

        # CMS detection via meta tags
        cms_patterns = {
            "Drupal": r'name="Generator" content="Drupal\s*([\d\.]+)',
            "Joomla": r'name="generator" content="Joomla!\s*([\d\.]+)',
            "Magento": r"Magento/([\d\.]+)",
            "Shopify": r"Shopify",
            "Wix": r"Wix",
            "Squarespace": r"Squarespace",
        }

        for cms, pattern in cms_patterns.items():
            match = re.search(pattern, body, re.IGNORECASE)
            if match:
                version = match.group(1) if match.groups() else None
                technologies.append({
                    "name": cms,
                    "version": version,
                    "categories": ["cms"],
                    "confidence": 90,
                })

        return technologies

    def _extract_version(self, text: str) -> Optional[str]:
        match = re.search(r"([\d]+\.[\d]+(?:\.[\d]+)?)", text)
        return match.group(1) if match else None

    async def _match_cves_by_technology(self, technologies: List[Dict[str, Any]], target: str) -> List[RCEFinding]:
        """Match CVEs based on detected technologies - PASSIVE only."""
        findings = []

        for tech in technologies:
            tech_name = tech.get("name")
            tech_version = tech.get("version")

            if tech_name in self.tech_cve_map:
                for cve_id in self.tech_cve_map[tech_name]:
                    cve_data = await self._fetch_cve_details(cve_id)
                    if cve_data and cve_data.get("cvss_score", 0) >= 7.0:
                        findings.append(RCEFinding(
                            target=target,
                            target_type="url",
                            vulnerability_type=f"Potential RCE: {cve_data.get('title', cve_id)}",
                            cve_id=cve_id,
                            severity=cve_data.get("severity", "high"),
                            cvss_score=cve_data.get("cvss_score", 0),
                            description=f"Technology {tech_name} {tech_version or ''} may be affected by {cve_id}. Passive detection based on version fingerprinting.",
                            evidence={
                                "detection_method": "passive_technology_fingerprint",
                                "matched_technology": tech_name,
                                "matched_version": tech_version,
                                "cve": cve_data,
                            },
                            exploit_available=cve_data.get("exploit_status") in ["exploit_available", "active_exploitation"],
                            exploit_url=None,
                            remediation=f"Verify {tech_name} version {tech_version or 'unknown'}, apply vendor patches if vulnerable",
                            references=cve_data.get("references", [])[:5],
                            discovered_at=datetime.utcnow(),
                        ))

        return findings

    async def _fetch_cve_details(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Fetch CVE details from NVD."""
        try:
            from app.services.nvd import fetch_cve_details
            return await fetch_cve_details(cve_id)
        except Exception:
            return None

    def _analyze_security_headers(self, headers: Dict, target: str) -> List[RCEFinding]:
        """Analyze security headers for missing protections."""
        findings = []

        security_headers = {
            "X-Frame-Options": ("Clickjacking protection missing", "medium", 5.3),
            "X-Content-Type-Options": ("MIME sniffing protection missing", "low", 3.7),
            "X-XSS-Protection": ("XSS protection header missing", "low", 3.7),
            "Content-Security-Policy": ("CSP header missing", "medium", 5.3),
            "Strict-Transport-Security": ("HSTS header missing", "medium", 5.3),
            "Referrer-Policy": ("Referrer policy missing", "low", 3.7),
            "Permissions-Policy": ("Permissions policy missing", "low", 3.7),
            "Cross-Origin-Embedder-Policy": ("COEP header missing", "low", 3.7),
            "Cross-Origin-Opener-Policy": ("COOP header missing", "low", 3.7),
            "Cross-Origin-Resource-Policy": ("CORP header missing", "low", 3.7),
        }

        for header, (description, severity, cvss) in security_headers.items():
            if header not in headers:
                findings.append(RCEFinding(
                    target=target,
                    target_type="url",
                    vulnerability_type=f"Missing Security Header: {header}",
                    cve_id=None,
                    severity=severity,
                    cvss_score=cvss,
                    description=description,
                    evidence={
                        "detection_method": "passive_header_analysis",
                        "header": header,
                    },
                    exploit_available=False,
                    exploit_url=None,
                    remediation=f"Add {header} header to server configuration",
                    references=[],
                    discovered_at=datetime.utcnow(),
                ))

        return findings

    def _check_information_disclosure(self, headers: Dict, body: str, target: str) -> List[RCEFinding]:
        """Check for information disclosure in headers and body."""
        findings = []

        # Server version disclosure
        server = headers.get("Server", "")
        if server and ("apache" in server.lower() or "nginx" in server.lower()):
            version_match = re.search(r"([\d]+\.[\d]+(?:\.[\d]+)?)", server)
            if version_match:
                findings.append(RCEFinding(
                    target=target,
                    target_type="url",
                    vulnerability_type="Server Version Disclosure",
                    cve_id=None,
                    severity="low",
                    cvss_score=2.6,
                    description=f"Server header reveals version: {server}",
                    evidence={
                        "detection_method": "passive_info_disclosure",
                        "disclosed_version": version_match.group(1),
                        "header": "Server",
                    },
                    exploit_available=False,
                    exploit_url=None,
                    remediation="Configure server to hide version in Server header",
                    references=[],
                    discovered_at=datetime.utcnow(),
                ))

        # X-Powered-By version disclosure
        powered_by = headers.get("X-Powered-By", "")
        if powered_by:
            version_match = re.search(r"([\d]+\.[\d]+(?:\.[\d]+)?)", powered_by)
            if version_match:
                findings.append(RCEFinding(
                    target=target,
                    target_type="url",
                    vulnerability_type="X-Powered-By Version Disclosure",
                    cve_id=None,
                    severity="low",
                    cvss_score=2.6,
                    description=f"X-Powered-By header reveals version: {powered_by}",
                    evidence={
                        "detection_method": "passive_info_disclosure",
                        "disclosed_version": version_match.group(1),
                        "header": "X-Powered-By",
                    },
                    exploit_available=False,
                    exploit_url=None,
                    remediation="Remove or obfuscate X-Powered-By header",
                    references=[],
                    discovered_at=datetime.utcnow(),
                ))

        return findings

    async def _check_ssl_tls_passive(self, target: str) -> List[RCEFinding]:
        """Passive SSL/TLS configuration analysis."""
        findings = []

        try:
            import ssl
            import socket

            hostname = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((hostname, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cipher = ssock.cipher()
                    version = ssock.version()
                    cert = ssock.getpeercert()

                    # Check TLS version
                    if version in ["TLSv1", "TLSv1.1"]:
                        findings.append(RCEFinding(
                            target=target,
                            target_type="url",
                            vulnerability_type=f"Deprecated TLS Version: {version}",
                            cve_id="CVE-2021-3450",
                            severity="high",
                            cvss_score=7.4,
                            description=f"Server supports deprecated TLS version {version}",
                            evidence={
                                "detection_method": "passive_ssl_analysis",
                                "tls_version": version,
                            },
                            exploit_available=False,
                            exploit_url=None,
                            remediation="Disable TLS 1.0 and 1.1, enforce TLS 1.2+",
                            references=["https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-3450"],
                            discovered_at=datetime.utcnow(),
                        ))

                    # Check cipher strength
                    if cipher:
                        cipher_name = cipher[0]
                        if any(weak in cipher_name for weak in ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON"]):
                            findings.append(RCEFinding(
                                target=target,
                                target_type="url",
                                vulnerability_type=f"Weak Cipher Suite: {cipher_name}",
                                cve_id=None,
                                severity="medium",
                                cvss_score=5.3,
                                description=f"Server supports weak cipher: {cipher_name}",
                                evidence={
                                    "detection_method": "passive_ssl_analysis",
                                    "cipher": cipher_name,
                                },
                                exploit_available=False,
                                exploit_url=None,
                                remediation="Disable weak cipher suites, enforce strong ciphers only",
                                references=[],
                                discovered_at=datetime.utcnow(),
                            ))

                    # Check certificate
                    if cert:
                        import datetime as dt
                        not_after = cert.get("notAfter", "")
                        try:
                            exp_date = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            days_until_expiry = (exp_date - dt.datetime.utcnow()).days
                            if days_until_expiry < 30:
                                findings.append(RCEFinding(
                                    target=target,
                                    target_type="url",
                                    vulnerability_type="SSL Certificate Expiring Soon",
                                    cve_id=None,
                                    severity="medium" if days_until_expiry < 7 else "low",
                                    cvss_score=4.3,
                                    description=f"Certificate expires in {days_until_expiry} days",
                                    evidence={
                                        "detection_method": "passive_ssl_analysis",
                                        "days_until_expiry": days_until_expiry,
                                    },
                                    exploit_available=False,
                                    exploit_url=None,
                                    remediation="Renew SSL certificate before expiration",
                                    references=[],
                                    discovered_at=datetime.utcnow(),
                                ))
                        except Exception:
                            pass

                        # Check for self-signed
                        issuer = dict(x[0] for x in cert.get("issuer", []))
                        subject = dict(x[0] for x in cert.get("subject", []))
                        if issuer.get("commonName") == subject.get("commonName"):
                            findings.append(RCEFinding(
                                target=target,
                                target_type="url",
                                vulnerability_type="Self-Signed Certificate",
                                cve_id=None,
                                severity="medium",
                                cvss_score=5.3,
                                description="Certificate appears to be self-signed",
                                evidence={
                                    "detection_method": "passive_ssl_analysis",
                                },
                                exploit_available=False,
                                exploit_url=None,
                                remediation="Use valid CA-signed certificate",
                                references=[],
                                discovered_at=datetime.utcnow(),
                            ))

        except Exception as e:
            logger.warning("Passive SSL analysis error", target=target, error=str(e))

        return findings

    async def _scan_network_target(self, target: str) -> List[RCEFinding]:
        """Network service enumeration - passive banner grabbing only."""
        findings = []

        try:
            from app.services.osint import scan_ports

            ports = [
                21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
                143, 443, 445, 993, 995, 1723, 3306, 3389,
                5432, 5900, 6379, 8080, 8443, 27017,
            ]
            port_results = await scan_ports(target, ports)

            for port_info in port_results:
                port = port_info.get("port")
                service = port_info.get("service", "").lower()
                banner = port_info.get("banner", "")

                rce_services = {
                    21: ("ftp", "FTP service - potential for anonymous access or known vulns"),
                    22: ("ssh", "SSH service - check for weak algorithms"),
                    23: ("telnet", "Telnet - cleartext protocol, high risk"),
                    135: ("msrpc", "MSRPC - potential for remote code execution"),
                    139: ("netbios", "NetBIOS - information disclosure"),
                    445: ("smb", "SMB - high risk for RCE (EternalBlue, etc.)"),
                    3389: ("rdp", "RDP - potential for BlueKeep, credential theft"),
                    5900: ("vnc", "VNC - often weak/no authentication"),
                    6379: ("redis", "Redis - potential for unauthorized access"),
                    27017: ("mongodb", "MongoDB - potential for unauthorized access"),
                    3306: ("mysql", "MySQL - check for default credentials"),
                    5432: ("postgresql", "PostgreSQL - check for default credentials"),
                    8080: ("http-proxy", "HTTP proxy - potential for open proxy"),
                    8443: ("https-alt", "HTTPS alternate - check cert"),
                }

                if port in rce_services:
                    svc_name, desc = rce_services[port]
                    severity = "high" if port in [445, 3389, 5900, 6379, 27017, 23] else "medium"
                    cvss = 7.5 if port in [445, 3389, 5900, 6379, 27017, 23] else 5.3

                    findings.append(RCEFinding(
                        target=target,
                        target_type="ip",
                        vulnerability_type=f"Exposed {svc_name.upper()} Service",
                        cve_id=None,
                        severity=severity,
                        cvss_score=cvss,
                        description=f"{desc} on port {port}",
                        evidence={
                            "detection_method": "passive_port_scan",
                            "port": port,
                            "service": service,
                            "banner": banner[:200] if banner else None,
                            "state": "open",
                        },
                        exploit_available=True,
                        exploit_url=None,
                        remediation=f"Restrict access to port {port}, enable authentication, apply security patches, disable if not needed",
                        references=[],
                        discovered_at=datetime.utcnow(),
                    ))

        except Exception as e:
            logger.warning("Network scan error", target=target, error=str(e))

        return findings

    async def _check_known_rce_cves_passive(self, target: str) -> List[RCEFinding]:
        """Check against known RCE CVEs - passive database matching only."""
        findings = []

        try:
            from app.services.nvd import fetch_cve_details

            # High-profile RCE CVEs to check against
            rce_cves = [
                "CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105", "CVE-2021-44832",  # Log4Shell
                "CVE-2022-22965", "CVE-2022-22963",  # Spring4Shell, Spring Cloud
                "CVE-2022-26134", "CVE-2021-26084",  # Confluence
                "CVE-2019-11581",  # Jira
                "CVE-2024-23897",  # Jenkins
                "CVE-2021-22205",  # GitLab
                "CVE-2017-5638",  # Struts
                "CVE-2012-1823",  # PHP CGI
                "CVE-2020-1472",  # Zerologon
                "CVE-2021-34527", "CVE-2021-36934",  # PrintNightmare
                "CVE-2022-30190",  # Follina
                "CVE-2023-23397",  # Outlook
                "CVE-2023-4863",   # WebP
                "CVE-2023-3519",   # NetScaler
                "CVE-2024-21413",  # Outlook
                "CVE-2024-3094",   # xz utils
                "CVE-2024-4577",   # PHP CGI
                "CVE-2024-5693",   # CrushFTP
            ]

            for cve_id in rce_cves:
                cve_data = await fetch_cve_details(cve_id)
                if cve_data and cve_data.get("cvss_score", 0) >= 7.0:
                    findings.append(RCEFinding(
                        target=target,
                        target_type="both",
                        vulnerability_type=f"Known RCE CVE: {cve_data.get('title', cve_id)}",
                        cve_id=cve_id,
                        severity=cve_data.get("severity", "high"),
                        cvss_score=cve_data.get("cvss_score", 0),
                        description=f"Known high-severity RCE vulnerability. Passive check - verify if target is affected via version detection.",
                        evidence={
                            "detection_method": "passive_cve_database",
                            "cve": cve_data,
                            "note": "Passive database match - requires version verification",
                        },
                        exploit_available=cve_data.get("exploit_status") in ["exploit_available", "active_exploitation"],
                        exploit_url=None,
                        remediation="Apply vendor patches, implement mitigations, monitor for exploitation",
                        references=cve_data.get("references", [])[:5],
                        discovered_at=datetime.utcnow(),
                    ))

        except Exception as e:
            logger.warning("Passive CVE check error", target=target, error=str(e))

        return findings


async def scan_target_for_rce(target: str, target_type: str = "auto") -> List[Dict[str, Any]]:
    """
    Passive RCE vulnerability scan entry point.
    
    IMPORTANT: This function performs PASSIVE detection only.
    No exploit payloads are sent to target systems.
    """
    scanner = BBPRCEScanner()
    findings = await scanner.scan_target_for_rce(target, target_type)
    return [
        {
            "target": f.target,
            "target_type": f.target_type,
            "vulnerability_type": f.vulnerability_type,
            "cve_id": f.cve_id,
            "severity": f.severity,
            "cvss_score": f.cvss_score,
            "description": f.description,
            "evidence": f.evidence,
            "exploit_available": f.exploit_available,
            "exploit_url": f.exploit_url,
            "remediation": f.remediation,
            "references": f.references,
            "discovered_at": f.discovered_at.isoformat(),
        }
        for f in findings
    ]


async def fetch_rce_relevant_bbp_programs(keyword: str = None) -> List[Dict[str, Any]]:
    scanner = BBPRCEScanner()
    programs = await scanner.fetch_bbp_programs(keyword=keyword)
    rce_programs = [p for p in programs if p.rce_relevant]
    return [
        {
            "platform": p.platform,
            "program_name": p.program_name,
            "handle": p.handle,
            "url": p.url,
            "scope": p.scope,
            "out_of_scope": p.out_of_scope,
            "rewards": p.rewards,
            "rce_relevant": p.rce_relevant,
        }
        for p in rce_programs
    ]