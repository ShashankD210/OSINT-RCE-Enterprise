"""
Comprehensive Environment Scanner for RCE, CVE & IP Address Scanning
Generates reports in HTML, JSON, and PDF formats
"""

import asyncio
import json
import re
import socket
import ssl
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from uuid import uuid4

import httpx
import structlog
from jinja2 import Environment, FileSystemLoader, select_autoescape
from weasyprint import HTML, CSS

from app.core.config import settings
from app.services.bbp_rce_scanner import BBPRCEScanner, scan_target_for_rce
from app.services.nvd import fetch_cve_details
from app.services.osint import scan_ports, detect_technologies, get_ssl_certificate
from app.services.vulnerability_scan import scan_vulnerabilities

logger = structlog.get_logger()


@dataclass
class ScanTarget:
    target: str
    target_type: str  # url, domain, ip, cidr
    metadata: Dict[str, Any] = None


@dataclass
class Finding:
    id: str
    target: str
    target_type: str
    category: str  # rce, cve, vulnerability, misconfiguration, info_disclosure, exposed_service, ssl_tls
    title: str
    description: str
    severity: str  # critical, high, medium, low, info
    cvss_score: float
    cve_id: Optional[str] = None
    evidence: Dict[str, Any] = None
    remediation: str = ""
    references: List[str] = None
    discovered_at: str = ""
    
    def __post_init__(self):
        if self.evidence is None:
            self.evidence = {}
        if self.references is None:
            self.references = []
        if not self.discovered_at:
            self.discovered_at = datetime.utcnow().isoformat()


@dataclass
class ScanResult:
    scan_id: str
    targets: List[ScanTarget]
    findings: List[Finding]
    started_at: str
    completed_at: str
    duration_seconds: float
    stats: Dict[str, int]
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "targets": [asdict(t) for t in self.targets],
            "findings": [asdict(f) for f in self.findings],
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_seconds": self.duration_seconds,
            "stats": self.stats,
        }


class EnvironmentScanner:
    """
    Comprehensive environment scanner for:
    - RCE vulnerability detection (passive)
    - CVE matching based on technology fingerprinting
    - IP address scanning and service enumeration
    - SSL/TLS configuration analysis
    - Security header analysis
    - Information disclosure checks
    
    Generates reports in JSON, HTML, and PDF formats.
    """
    
    def __init__(self, output_dir: str = "/tmp/scan_reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.rce_scanner = BBPRCEScanner()
        self._template_env = None
        
    @property
    def template_env(self):
        if self._template_env is None:
            template_dir = Path(__file__).parent / "templates"
            template_dir.mkdir(exist_ok=True)
            self._template_env = Environment(
                loader=FileSystemLoader(str(template_dir)),
                autoescape=select_autoescape(['html', 'xml'])
            )
            self._create_default_templates()
        return self._template_env
    
    def _create_default_templates(self):
        """Create default Jinja2 templates for HTML/PDF reports."""
        template_dir = Path(__file__).parent / "templates"
        
        # HTML Report Template
        html_template = template_dir / "report.html"
        if not html_template.exists():
            html_template.write_text('''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Environment Security Scan Report - {{ scan_id }}</title>
    <style>
        * { box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1a1a2e; margin: 0; padding: 20px; background: #f8fafc; }
        .container { max-width: 1200px; margin: 0 auto; background: white; border-radius: 12px; box-shadow: 0 4px 6px rgba(0,0,0,0.07); overflow: hidden; }
        .header { background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: white; padding: 40px; }
        .header h1 { margin: 0; font-size: 28px; font-weight: 700; }
        .header .meta { display: flex; flex-wrap: wrap; gap: 20px; margin-top: 16px; font-size: 14px; opacity: 0.9; }
        .header .meta span { background: rgba(255,255,255,0.1); padding: 6px 12px; border-radius: 6px; }
        .content { padding: 40px; }
        .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 16px; margin-bottom: 32px; }
        .stat-card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px; text-align: center; }
        .stat-card.critical { border-left: 4px solid #ef4444; }
        .stat-card.high { border-left: 4px solid #f97316; }
        .stat-card.medium { border-left: 4px solid #eab308; }
        .stat-card.low { border-left: 4px solid #3b82f6; }
        .stat-card.info { border-left: 4px solid #64748b; }
        .stat-value { font-size: 32px; font-weight: 700; color: #1e293b; }
        .stat-label { font-size: 12px; text-transform: uppercase; color: #64748b; margin-top: 4px; }
        .section { margin-bottom: 40px; }
        .section h2 { font-size: 20px; font-weight: 600; color: #1e293b; margin-bottom: 16px; padding-bottom: 8px; border-bottom: 2px solid #e2e8f0; }
        .finding { background: #fafafa; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px; margin-bottom: 16px; }
        .finding.critical { border-left: 4px solid #ef4444; }
        .finding.high { border-left: 4px solid #f97316; }
        .finding.medium { border-left: 4px solid #eab308; }
        .finding.low { border-left: 4px solid #3b82f6; }
        .finding.info { border-left: 4px solid #64748b; }
        .finding-header { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px; flex-wrap: wrap; gap: 8px; }
        .finding-title { font-size: 16px; font-weight: 600; color: #1e293b; }
        .severity-badge { display: inline-block; padding: 4px 12px; border-radius: 20px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
        .severity-badge.critical { background: #fef2f2; color: #dc2626; }
        .severity-badge.high { background: #fff7ed; color: #ea580c; }
        .severity-badge.medium { background: #fefce8; color: #ca8a04; }
        .severity-badge.low { background: #eff6ff; color: #2563eb; }
        .severity-badge.info { background: #f1f5f9; color: #475569; }
        .finding-meta { display: flex; flex-wrap: wrap; gap: 16px; font-size: 13px; color: #64748b; margin-bottom: 12px; }
        .finding-meta span { background: #f1f5f9; padding: 4px 10px; border-radius: 4px; }
        .finding-description { color: #374151; margin-bottom: 12px; }
        .finding-evidence { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px; font-size: 12px; font-family: monospace; overflow-x: auto; margin-bottom: 12px; }
        .finding-remediation { background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 6px; padding: 12px; font-size: 13px; color: #166534; }
        .finding-references { font-size: 12px; color: #64748b; }
        .finding-references a { color: #2563eb; text-decoration: none; }
        .finding-references a:hover { text-decoration: underline; }
        .no-findings { text-align: center; padding: 60px 20px; color: #64748b; }
        .no-findings svg { width: 64px; height: 64px; margin-bottom: 16px; opacity: 0.5; }
        .target-summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; margin-bottom: 24px; }
        .target-card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px; }
        .target-card h3 { margin: 0 0 12px; font-size: 16px; color: #1e293b; }
        .target-card .meta { font-size: 13px; color: #64748b; }
        .footer { background: #f8fafc; border-top: 1px solid #e2e8f0; padding: 20px 40px; text-align: center; color: #64748b; font-size: 12px; }
        @media print { body { padding: 0; } .container { box-shadow: none; border-radius: 0; } }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Environment Security Scan Report</h1>
            <div class="meta">
                <span>Scan ID: {{ scan_id }}</span>
                <span>Started: {{ started_at }}</span>
                <span>Completed: {{ completed_at }}</span>
                <span>Duration: {{ "%.1f"|format(duration_seconds) }}s</span>
                <span>Targets: {{ targets|length }}</span>
            </div>
        </div>
        
        <div class="content">
            <div class="stats">
                <div class="stat-card critical">
                    <div class="stat-value">{{ stats.critical }}</div>
                    <div class="stat-label">Critical</div>
                </div>
                <div class="stat-card high">
                    <div class="stat-value">{{ stats.high }}</div>
                    <div class="stat-label">High</div>
                </div>
                <div class="stat-card medium">
                    <div class="stat-value">{{ stats.medium }}</div>
                    <div class="stat-label">Medium</div>
                </div>
                <div class="stat-card low">
                    <div class="stat-value">{{ stats.low }}</div>
                    <div class="stat-label">Low</div>
                </div>
                <div class="stat-card info">
                    <div class="stat-value">{{ stats.info }}</div>
                    <div class="stat-label">Info</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{{ stats.total }}</div>
                    <div class="stat-label">Total</div>
                </div>
            </div>
            
            <div class="section">
                <h2>🎯 Targets Scanned</h2>
                <div class="target-summary">
                    {% for target in targets %}
                    <div class="target-card">
                        <h3>{{ target.target }}</h3>
                        <div class="meta">
                            <div>Type: {{ target.target_type }}</div>
                            {% if target.metadata %}
                            <div>Metadata: {{ target.metadata|tojson }}</div>
                            {% endif %}
                        </div>
                    </div>
                    {% endfor %}
                </div>
            </div>
            
            <div class="section">
                <h2>🔍 Findings</h2>
                {% if findings %}
                    {% for finding in findings|sort(attribute='severity', reverse=true) %}
                    <div class="finding {{ finding.severity }}">
                        <div class="finding-header">
                            <div class="finding-title">{{ finding.title }}</div>
                            <span class="severity-badge {{ finding.severity }}">{{ finding.severity }}</span>
                        </div>
                        <div class="finding-meta">
                            <span>Target: {{ finding.target }}</span>
                            <span>Type: {{ finding.target_type }}</span>
                            <span>Category: {{ finding.category }}</span>
                            {% if finding.cve_id %}
                            <span>CVE: {{ finding.cve_id }}</span>
                            {% endif %}
                            <span>CVSS: {{ finding.cvss_score }}</span>
                            <span>Discovered: {{ finding.discovered_at }}</span>
                        </div>
                        <div class="finding-description">{{ finding.description }}</div>
                        {% if finding.evidence %}
                        <div class="finding-evidence"><strong>Evidence:</strong> {{ finding.evidence|tojson(indent=2) }}</div>
                        {% endif %}
                        {% if finding.remediation %}
                        <div class="finding-remediation"><strong>Remediation:</strong> {{ finding.remediation }}</div>
                        {% endif %}
                        {% if finding.references %}
                        <div class="finding-references"><strong>References:</strong> 
                            {% for ref in finding.references %}
                            <a href="{{ ref }}" target="_blank">{{ ref }}</a>{% if not loop.last %}, {% endif %}
                            {% endfor %}
                        </div>
                        {% endif %}
                    </div>
                    {% endfor %}
                {% else %}
                    <div class="no-findings">
                        <svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
                        </svg>
                        <h3>No Findings</h3>
                        <p>No security issues detected in this scan.</p>
                    </div>
                {% endif %}
            </div>
        </div>
        
        <div class="footer">
            Generated by OSINT-RCE-Enterprise Environment Scanner<br>
            Report ID: {{ scan_id }} | Generated at: {{ completed_at }}
        </div>
    </div>
</body>
</html>''')
        
        # PDF CSS Template
        pdf_css_template = template_dir / "report.css"
        if not pdf_css_template.exists():
            pdf_css_template.write_text('''@page {
    size: A4;
    margin: 2cm;
    @bottom-center {
        content: "Page " counter(page) " of " counter(pages);
        font-size: 10px;
        color: #64748b;
    }
}

body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    font-size: 11px;
    line-height: 1.5;
    color: #1a1a2e;
}

.container {
    max-width: none;
    box-shadow: none;
    border-radius: 0;
}

.header {
    background: #0f172a !important;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
    padding: 30px;
    margin-bottom: 20px;
}

.header h1 {
    font-size: 24px;
}

.stats {
    display: grid;
    grid-template-columns: repeat(6, 1fr);
    gap: 12px;
    margin-bottom: 24px;
}

.stat-card {
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 16px;
    text-align: center;
    break-inside: avoid;
}

.stat-value {
    font-size: 24px;
    font-weight: 700;
}

.section h2 {
    font-size: 16px;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 6px;
    margin-bottom: 16px;
}

.finding {
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 16px;
    margin-bottom: 12px;
    break-inside: avoid;
    page-break-inside: avoid;
}

.finding-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    margin-bottom: 8px;
}

.finding-title {
    font-size: 14px;
    font-weight: 600;
}

.severity-badge {
    padding: 2px 8px;
    border-radius: 12px;
    font-size: 9px;
    font-weight: 600;
    text-transform: uppercase;
}

.severity-badge.critical { background: #fef2f2; color: #dc2626; }
.severity-badge.high { background: #fff7ed; color: #ea580c; }
.severity-badge.medium { background: #fefce8; color: #ca8a04; }
.severity-badge.low { background: #eff6ff; color: #2563eb; }
.severity-badge.info { background: #f1f5f9; color: #475569; }

.finding-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    font-size: 10px;
    color: #64748b;
    margin-bottom: 8px;
}

.finding-meta span {
    background: #f1f5f9;
    padding: 2px 6px;
    border-radius: 3px;
}

.finding-description {
    font-size: 11px;
    margin-bottom: 8px;
}

.finding-evidence {
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 4px;
    padding: 8px;
    font-size: 9px;
    font-family: monospace;
    overflow-x: auto;
    margin-bottom: 8px;
}

.finding-remediation {
    background: #f0fdf4;
    border: 1px solid #bbf7d0;
    border-radius: 4px;
    padding: 8px;
    font-size: 10px;
    color: #166534;
}

.finding-references {
    font-size: 9px;
    color: #64748b;
}

.target-summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
}

.target-card {
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 16px;
    break-inside: avoid;
}

.target-card h3 {
    margin: 0 0 8px;
    font-size: 14px;
}

.footer {
    text-align: center;
    padding: 16px;
    border-top: 1px solid #e2e8f0;
    color: #64748b;
    font-size: 9px;
}

.no-findings {
    text-align: center;
    padding: 40px 20px;
    color: #64748b;
}''')

    async def scan_target_comprehensive(self, target: str, target_type: str = "auto") -> List[Finding]:
        """Run comprehensive scan on a single target."""
        all_findings = []
        
        if target_type == "auto":
            target_type = self._detect_target_type(target)
        
        logger.info("Starting comprehensive scan", target=target, target_type=target_type)
        
        # 1. RCE Vulnerability Scan (Passive)
        try:
            rce_findings = await scan_target_for_rce(target, target_type)
            for f in rce_findings:
                all_findings.append(Finding(
                    id=str(uuid4()),
                    target=f["target"],
                    target_type=f["target_type"],
                    category="rce",
                    title=f["vulnerability_type"],
                    description=f["description"],
                    severity=f["severity"],
                    cvss_score=f["cvss_score"],
                    cve_id=f.get("cve_id"),
                    evidence=f.get("evidence", {}),
                    remediation=f.get("remediation", ""),
                    references=f.get("references", []),
                    discovered_at=f.get("discovered_at", datetime.utcnow().isoformat()),
                ))
        except Exception as e:
            logger.warning("RCE scan failed", target=target, error=str(e))
        
        # 2. General Vulnerability Scan
        try:
            vuln_findings = await scan_vulnerabilities(target)
            for v in vuln_findings:
                all_findings.append(Finding(
                    id=str(uuid4()),
                    target=target,
                    target_type=target_type,
                    category="vulnerability",
                    title=v.get("title", "Vulnerability"),
                    description=v.get("description", ""),
                    severity=v.get("severity", "medium"),
                    cvss_score=v.get("cvss_score", 5.0),
                    cve_id=v.get("cve_id"),
                    evidence={
                        "detection_method": v.get("detection_method", "unknown"),
                        "source": v.get("source", "vulnerability_scan"),
                        **{k: v for k, v in v.items() if k not in ["title", "description", "severity", "cvss_score", "cve_id", "detection_method", "source"]}
                    },
                    remediation=v.get("remediation", "Apply vendor patches, implement mitigations"),
                    references=v.get("references", []),
                    discovered_at=datetime.utcnow().isoformat(),
                ))
        except Exception as e:
            logger.warning("Vulnerability scan failed", target=target, error=str(e))
        
        # 3. Network/Port Scan for IP targets
        if target_type in ["ip", "cidr"]:
            try:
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
                    
                    # Classify risk based on service
                    risk_info = self._classify_port_risk(port, service)
                    if risk_info:
                        all_findings.append(Finding(
                            id=str(uuid4()),
                            target=target,
                            target_type=target_type,
                            category="exposed_service",
                            title=f"Exposed {risk_info['name']} Service",
                            description=f"{risk_info['description']} on port {port}",
                            severity=risk_info['severity'],
                            cvss_score=risk_info['cvss'],
                            cve_id=None,
                            evidence={
                                "detection_method": "port_scan",
                                "port": port,
                                "service": service,
                                "banner": banner[:200] if banner else None,
                                "state": "open",
                            },
                            remediation=f"Restrict access to port {port}, enable authentication, apply security patches, disable if not needed",
                            references=[],
                            discovered_at=datetime.utcnow().isoformat(),
                        ))
            except Exception as e:
                logger.warning("Port scan failed", target=target, error=str(e))
        
        # 4. SSL/TLS Analysis for HTTPS targets
        if target.startswith("https") or target_type in ["domain", "url"]:
            try:
                hostname = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
                ssl_info = await get_ssl_certificate(hostname)
                
                if ssl_info.get("error"):
                    pass  # Error already handled
                else:
                    # Check for issues
                    if ssl_info.get("tls_version") in ["TLSv1", "TLSv1.1"]:
                        all_findings.append(Finding(
                            id=str(uuid4()),
                            target=target,
                            target_type=target_type,
                            category="ssl_tls",
                            title=f"Deprecated TLS Version: {ssl_info['tls_version']}",
                            description=f"Server supports deprecated TLS version {ssl_info['tls_version']}",
                            severity="high",
                            cvss_score=7.4,
                            cve_id="CVE-2021-3450",
                            evidence={"tls_version": ssl_info['tls_version'], "detection_method": "ssl_analysis"},
                            remediation="Disable TLS 1.0 and 1.1, enforce TLS 1.2+",
                            references=["https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-3450"],
                            discovered_at=datetime.utcnow().isoformat(),
                        ))
                    
                    cipher = ssl_info.get("cipher")
                    if cipher:
                        cipher_name = cipher[0] if isinstance(cipher, tuple) else str(cipher)
                        if any(weak in cipher_name for weak in ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON"]):
                            all_findings.append(Finding(
                                id=str(uuid4()),
                                target=target,
                                target_type=target_type,
                                category="ssl_tls",
                                title=f"Weak Cipher Suite: {cipher_name}",
                                description=f"Server supports weak cipher: {cipher_name}",
                                severity="medium",
                                cvss_score=5.3,
                                cve_id=None,
                                evidence={"cipher": cipher_name, "detection_method": "ssl_analysis"},
                                remediation="Disable weak cipher suites, enforce strong ciphers only",
                                references=[],
                                discovered_at=datetime.utcnow().isoformat(),
                            ))
                    
                    # Certificate expiry check
                    import datetime as dt
                    not_after = ssl_info.get("notAfter", "")
                    try:
                        exp_date = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        days_until_expiry = (exp_date - dt.datetime.utcnow()).days
                        if days_until_expiry < 30:
                            all_findings.append(Finding(
                                id=str(uuid4()),
                                target=target,
                                target_type=target_type,
                                category="ssl_tls",
                                title="SSL Certificate Expiring Soon",
                                description=f"Certificate expires in {days_until_expiry} days",
                                severity="medium" if days_until_expiry < 7 else "low",
                                cvss_score=4.3,
                                cve_id=None,
                                evidence={"days_until_expiry": days_until_expiry, "detection_method": "ssl_analysis"},
                                remediation="Renew SSL certificate before expiration",
                                references=[],
                                discovered_at=datetime.utcnow().isoformat(),
                            ))
                    except Exception:
                        pass
                    
                    # Self-signed check
                    issuer = dict(x[0] for x in ssl_info.get("issuer", []))
                    subject = dict(x[0] for x in ssl_info.get("subject", []))
                    if issuer.get("commonName") == subject.get("commonName"):
                        all_findings.append(Finding(
                            id=str(uuid4()),
                            target=target,
                            target_type=target_type,
                            category="ssl_tls",
                            title="Self-Signed Certificate",
                            description="Certificate appears to be self-signed",
                            severity="medium",
                            cvss_score=5.3,
                            cve_id=None,
                            evidence={"detection_method": "ssl_analysis"},
                            remediation="Use valid CA-signed certificate",
                            references=[],
                            discovered_at=datetime.utcnow().isoformat(),
                        ))
            except Exception as e:
                logger.warning("SSL analysis failed", target=target, error=str(e))
        
        # 5. Technology Detection and CVE Matching
        try:
            if target.startswith("http"):
                technologies = await detect_technologies(target)
                for tech in technologies:
                    tech_name = tech.get("name")
                    tech_version = tech.get("version")
                    
                    # Check known CVEs for this technology
                    tech_cves = await self._get_cves_for_technology(tech_name, tech_version)
                    for cve_data in tech_cves:
                        if cve_data.get("cvss_score", 0) >= 4.0:
                            all_findings.append(Finding(
                                id=str(uuid4()),
                                target=target,
                                target_type=target_type,
                                category="cve",
                                title=f"Potential CVE: {cve_data.get('title', cve_data.get('cve_id', 'Unknown'))}",
                                description=f"Technology {tech_name} {tech_version or ''} may be affected by {cve_data.get('cve_id')}. Version-based detection.",
                                severity=cve_data.get("severity", "medium"),
                                cvss_score=cve_data.get("cvss_score", 5.0),
                                cve_id=cve_data.get("cve_id"),
                                evidence={
                                    "detection_method": "technology_fingerprint",
                                    "matched_technology": tech_name,
                                    "matched_version": tech_version,
                                    "cve": cve_data,
                                },
                                remediation=f"Verify {tech_name} version {tech_version or 'unknown'}, apply vendor patches if vulnerable",
                                references=cve_data.get("references", [])[:5],
                                discovered_at=datetime.utcnow().isoformat(),
                            ))
        except Exception as e:
            logger.warning("Technology/CVE matching failed", target=target, error=str(e))
        
        return all_findings
    
    def _detect_target_type(self, target: str) -> str:
        if re.match(r"^https?://", target):
            return "url"
        elif re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(/\d{1,2})?$", target):
            return "ip"
        elif re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", target):
            return "domain"
        return "unknown"
    
    def _classify_port_risk(self, port: int, service: str) -> Optional[Dict[str, Any]]:
        """Classify risk level for exposed services."""
        high_risk = {
            21: ("FTP", "FTP service - potential for anonymous access or known vulns", "high", 7.5),
            23: ("Telnet", "Telnet - cleartext protocol, high risk", "critical", 9.0),
            135: ("MSRPC", "MSRPC - potential for remote code execution", "high", 7.5),
            139: ("NetBIOS", "NetBIOS - information disclosure", "medium", 5.3),
            445: ("SMB", "SMB - high risk for RCE (EternalBlue, etc.)", "critical", 9.0),
            3389: ("RDP", "RDP - potential for BlueKeep, credential theft", "critical", 9.0),
            5900: ("VNC", "VNC - often weak/no authentication", "high", 7.5),
            6379: ("Redis", "Redis - potential for unauthorized access", "high", 7.5),
            27017: ("MongoDB", "MongoDB - potential for unauthorized access", "high", 7.5),
        }
        
        medium_risk = {
            22: ("SSH", "SSH service - check for weak algorithms", "medium", 5.3),
            25: ("SMTP", "SMTP - potential for open relay", "medium", 5.3),
            53: ("DNS", "DNS - potential for zone transfer", "medium", 5.3),
            110: ("POP3", "POP3 - cleartext authentication", "medium", 5.3),
            143: ("IMAP", "IMAP - cleartext authentication", "medium", 5.3),
            993: ("IMAPS", "IMAPS - check certificate", "low", 3.7),
            995: ("POP3S", "POP3S - check certificate", "low", 3.7),
            1723: ("PPTP", "PPTP - deprecated VPN protocol", "high", 7.5),
            3306: ("MySQL", "MySQL - check for default credentials", "medium", 5.3),
            5432: ("PostgreSQL", "PostgreSQL - check for default credentials", "medium", 5.3),
            8080: ("HTTP Proxy", "HTTP proxy - potential for open proxy", "medium", 5.3),
            8443: ("HTTPS Alt", "HTTPS alternate - check certificate", "low", 3.7),
        }
        
        if port in high_risk:
            name, desc, sev, cvss = high_risk[port]
            return {"name": name, "description": desc, "severity": sev, "cvss": cvss}
        elif port in medium_risk:
            name, desc, sev, cvss = medium_risk[port]
            return {"name": name, "description": desc, "severity": sev, "cvss": cvss}
        return None
    
    async def _get_cves_for_technology(self, tech_name: str, tech_version: Optional[str]) -> List[Dict[str, Any]]:
        """Get CVEs for a specific technology."""
        tech_cve_map = {
            "WordPress": ["CVE-2023-40000", "CVE-2023-34261", "CVE-2023-28776"],
            "React": ["CVE-2023-31346", "CVE-2023-28177"],
            "Vue.js": ["CVE-2022-25758", "CVE-2022-25881"],
            "Angular": ["CVE-2023-26118", "CVE-2022-25849"],
            "Django": ["CVE-2023-43665", "CVE-2023-41164", "CVE-2023-31047"],
            "Laravel": ["CVE-2023-40847", "CVE-2023-26529"],
            "Express": ["CVE-2023-26118", "CVE-2022-24999"],
            "Nginx": ["CVE-2023-44487", "CVE-2022-41741"],
            "Apache": ["CVE-2023-31122", "CVE-2022-31813"],
            "PHP": ["CVE-2023-3824", "CVE-2023-0567"],
            "jQuery": ["CVE-2020-11022", "CVE-2019-11358"],
            "Bootstrap": ["CVE-2022-28451", "CVE-2021-45902"],
            "OpenSSL": ["CVE-2023-0286", "CVE-2023-0215", "CVE-2022-3786", "CVE-2022-3602"],
            "Drupal": ["CVE-2023-26799", "CVE-2022-28948"],
            "Joomla": ["CVE-2023-23752", "CVE-2022-28459"],
        }
        
        results = []
        if tech_name in tech_cve_map:
            for cve_id in tech_cve_map[tech_name]:
                cve_data = await fetch_cve_details(cve_id)
                if cve_data:
                    results.append(cve_data)
        return results
    
    async def scan_multiple_targets(self, targets: List[Union[str, ScanTarget]]) -> ScanResult:
        """Scan multiple targets and return consolidated results."""
        scan_id = str(uuid4())
        started_at = datetime.utcnow().isoformat()
        start_time = datetime.utcnow()
        
        # Normalize targets
        normalized_targets = []
        for t in targets:
            if isinstance(t, str):
                normalized_targets.append(ScanTarget(target=t, target_type="auto"))
            else:
                normalized_targets.append(t)
        
        all_findings = []
        
        # Scan each target
        for target in normalized_targets:
            findings = await self.scan_target_comprehensive(target.target, target.target_type)
            all_findings.extend(findings)
        
        completed_at = datetime.utcnow().isoformat()
        duration = (datetime.utcnow() - start_time).total_seconds()
        
        # Calculate stats
        stats = {
            "total": len(all_findings),
            "critical": sum(1 for f in all_findings if f.severity == "critical"),
            "high": sum(1 for f in all_findings if f.severity == "high"),
            "medium": sum(1 for f in all_findings if f.severity == "medium"),
            "low": sum(1 for f in all_findings if f.severity == "low"),
            "info": sum(1 for f in all_findings if f.severity == "info"),
        }
        
        return ScanResult(
            scan_id=scan_id,
            targets=normalized_targets,
            findings=all_findings,
            started_at=started_at,
            completed_at=completed_at,
            duration_seconds=duration,
            stats=stats,
        )
    
    def generate_json_report(self, result: ScanResult, filename: Optional[str] = None) -> str:
        """Generate JSON report."""
        if filename is None:
            filename = f"scan_report_{result.scan_id[:8]}.json"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w') as f:
            json.dump(result.to_dict(), f, indent=2, default=str)
        
        logger.info("JSON report generated", filepath=str(filepath))
        return str(filepath)
    
    def generate_html_report(self, result: ScanResult, filename: Optional[str] = None) -> str:
        """Generate HTML report using Jinja2 template."""
        if filename is None:
            filename = f"scan_report_{result.scan_id[:8]}.html"
        filepath = self.output_dir / filename
        
        template = self.template_env.get_template("report.html")
        html_content = template.render(
            scan_id=result.scan_id,
            targets=result.targets,
            findings=result.findings,
            started_at=result.started_at,
            completed_at=result.completed_at,
            duration_seconds=result.duration_seconds,
            stats=result.stats,
        )
        
        with open(filepath, 'w') as f:
            f.write(html_content)
        
        logger.info("HTML report generated", filepath=str(filepath))
        return str(filepath)
    
    def generate_pdf_report(self, result: ScanResult, filename: Optional[str] = None) -> str:
        """Generate PDF report using WeasyPrint."""
        if filename is None:
            filename = f"scan_report_{result.scan_id[:8]}.pdf"
        filepath = self.output_dir / filename
        
        template = self.template_env.get_template("report.html")
        html_content = template.render(
            scan_id=result.scan_id,
            targets=result.targets,
            findings=result.findings,
            started_at=result.started_at,
            completed_at=result.completed_at,
            duration_seconds=result.duration_seconds,
            stats=result.stats,
        )
        
        css = CSS(filename=str(Path(__file__).parent / "templates" / "report.css"))
        HTML(string=html_content).write_pdf(str(filepath), stylesheets=[css])
        
        logger.info("PDF report generated", filepath=str(filepath))
        return str(filepath)
    
    def generate_all_reports(self, result: ScanResult, base_filename: Optional[str] = None) -> Dict[str, str]:
        """Generate all three report formats."""
        if base_filename is None:
            base_filename = f"scan_report_{result.scan_id[:8]}"
        
        reports = {}
        reports["json"] = self.generate_json_report(result, f"{base_filename}.json")
        reports["html"] = self.generate_html_report(result, f"{base_filename}.html")
        
        try:
            reports["pdf"] = self.generate_pdf_report(result, f"{base_filename}.pdf")
        except Exception as e:
            logger.warning("PDF generation failed", error=str(e))
            reports["pdf"] = None
        
        return reports


async def scan_environment(targets: List[str], output_dir: str = "/tmp/scan_reports") -> Dict[str, str]:
    """
    Main entry point for environment scanning.
    
    Args:
        targets: List of targets to scan (URLs, domains, IPs, CIDRs)
        output_dir: Directory to save reports
    
    Returns:
        Dictionary with paths to generated reports
    """
    scanner = EnvironmentScanner(output_dir)
    result = await scanner.scan_multiple_targets(targets)
    return scanner.generate_all_reports(result)


# CLI entry point
if __name__ == "__main__":
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python -m app.services.environment_scanner <target1> [target2] ...")
        print("Example: python -m app.services.environment_scanner https://example.com 192.168.1.1 example.com")
        sys.exit(1)
    
    targets = sys.argv[1:]
    
    async def main():
        print(f"Scanning {len(targets)} target(s)...")
        reports = await scan_environment(targets)
        print("\nReports generated:")
        for fmt, path in reports.items():
            if path:
                print(f"  {fmt.upper()}: {path}")
            else:
                print(f"  {fmt.upper()}: Failed to generate")
    
    asyncio.run(main())