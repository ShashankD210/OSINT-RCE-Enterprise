# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.x.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security vulnerability, please report it responsibly:

### Private Disclosure
- **Email**: security@osint-rce.example.com
- **PGP Key**: Available on our [security page](https://osint-rce.example.com/security)
- **Response Time**: We aim to acknowledge within 48 hours

### What to Include
- Description of the vulnerability
- Steps to reproduce
- Potential impact assessment
- Suggested fix (if any)
- Your contact information

### What to Expect
1. Acknowledgment within 48 hours
2. Regular updates on investigation progress
3. Coordinated disclosure timeline
4. Credit in security advisories (if desired)

## Security Architecture

### Defense in Depth

```
┌─────────────────────────────────────────────────────────────┐
│                    Perimeter Security                       │
│  WAF │ DDoS Protection │ TLS 1.3 │ Rate Limiting │ GeoIP   │
└─────────────────────────────────────────────────────────────┘
                              │
┌─────────────────────────────────────────────────────────────┐
│                   Network Segmentation                      │
│  DMZ │ App Network │ Data Network │ Management Network     │
└─────────────────────────────────────────────────────────────┘
                              │
┌─────────────────────────────────────────────────────────────┐
│                  Application Security                       │
│  AuthZ/AuthN │ Input Validation │ Output Encoding │ CSP    │
│  Security Headers │ CSRF Protection │ Secure Cookies       │
└─────────────────────────────────────────────────────────────┘
                              │
┌─────────────────────────────────────────────────────────────┐
│                    Data Protection                          │
│  Encryption at Rest │ Encryption in Transit │ Key Mgmt     │
│  Data Classification │ PII Handling │ Data Retention       │
└─────────────────────────────────────────────────────────────┘
```

### Authentication & Authorization

- **Authentication**: JWT with RS256, refresh token rotation
- **Authorization**: RBAC with ABAC for fine-grained control
- **MFA**: TOTP, WebAuthn/FIDO2 support
- **Session Management**: Secure, HttpOnly, SameSite=Strict cookies
- **Password Policy**: Argon2id hashing, minimum 12 chars, breach checking

### API Security

- **Rate Limiting**: Token bucket algorithm per user/IP
- **Input Validation**: Pydantic schemas with strict validation
- **Output Encoding**: Automatic context-aware encoding
- **API Versioning**: Explicit versioning in URL path
- **Audit Logging**: All state-changing operations logged

## Threat Model

### STRIDE Analysis

| Threat | Mitigation |
|--------|------------|
| **Spoofing** | MFA, certificate pinning, mutual TLS |
| **Tampering** | Input validation, digital signatures, WAF |
| **Repudiation** | Immutable audit logs, blockchain anchoring |
| **Information Disclosure** | Encryption, data minimization, access controls |
| **Denial of Service** | Rate limiting, auto-scaling, circuit breakers |
| **Elevation of Privilege** | Least privilege, RBAC, regular access reviews |

### Attack Surface

1. **Public API Endpoints** - Authenticated, rate-limited, validated
2. **WebSocket Connections** - Authenticated, message validation
3. **File Uploads** - Type validation, sandboxed processing, AV scanning
4. **Third-party Integrations** - OAuth 2.0, scoped tokens, monitoring
5. **Database Access** - Parameterized queries, read replicas, audit

## Secure Development Lifecycle

### Code Security

- **SAST**: GitHub CodeQL on every PR
- **DAST**: OWASP ZAP in CI pipeline
- **SCA**: Dependabot + Snyk for dependency scanning
- **Secrets Detection**: TruffleHog in pre-commit and CI
- **Container Scanning**: Trivy for base images and built images

### Security Testing

```bash
# Run security scans locally
# SAST
docker run --rm -v $(pwd):/src github/codeql-cli analyze /src

# Dependency scanning
docker run --rm -v $(pwd):/src anchore/syft /src

# Container scanning
trivy image osint-rce-backend:latest

# DAST (requires running instance)
docker run --rm -t owasp/zap2docker-stable zap-baseline.py -t http://localhost:8000
```

### Pre-commit Hooks

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/trufflesecurity/truffleHog
    hooks:
      - id: truffleHog
  - repo: https://github.com/psf/bandit
    hooks:
      - id: bandit
  - repo: https://github.com/pycqa/flake8
    hooks:
      - id: flake8
```

## Infrastructure Security

### Container Hardening

- **Non-root user**: All containers run as `appuser` (UID 1000)
- **Read-only root filesystem**: Where possible
- **Dropped capabilities**: `ALL` dropped, only required added
- **No new privileges**: `security_opt: no-new-privileges:true`
- **Resource limits**: CPU/Memory limits on all containers

### Network Policies

```yaml
# Kubernetes NetworkPolicy example
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: backend-policy
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: frontend
        - podSelector:
            matchLabels:
              app: nginx
      ports:
        - protocol: TCP
          port: 8000
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: postgres
      ports:
        - protocol: TCP
          port: 5432
    - to:
        - podSelector:
            matchLabels:
              app: redis
      ports:
        - protocol: TCP
          port: 6379
```

### Secrets Management

- **Development**: `.env` files (gitignored)
- **Staging/Production**: HashiCorp Vault / AWS Secrets Manager / Azure Key Vault
- **Kubernetes**: Sealed Secrets / External Secrets Operator
- **Rotation**: Automated 90-day rotation for service accounts

## Compliance & Audit

### Frameworks Supported

| Framework | Status | Evidence |
|-----------|--------|----------|
| SOC 2 Type II | In Progress | Audit logs, access controls |
| ISO 27001 | Planned | Risk register, policies |
| NIST CSF | Implemented | Identify, Protect, Detect, Respond, Recover |
| GDPR | Implemented | DPIA, data subject rights, breach notification |

### Audit Logging

All security-relevant events are logged:
- Authentication events (success/failure)
- Authorization decisions
- Data access (read/write/delete)
- Configuration changes
- Administrative actions
- Security scan results

Log format: JSON with structured fields for SIEM integration.

### Data Protection

- **Classification**: Public, Internal, Confidential, Restricted
- **Encryption**: AES-256-GCM at rest, TLS 1.3 in transit
- **Key Management**: HSM-backed, automatic rotation
- **Retention**: Configurable per data class
- **Disposal**: Cryptographic erasure

## Incident Response

### Response Phases

1. **Detection** - Automated alerts, user reports
2. **Analysis** - Triage, impact assessment
3. **Containment** - Network isolation, account suspension
4. **Eradication** - Root cause removal, patching
5. **Recovery** - Service restoration, validation
6. **Lessons Learned** - Post-mortem, improvements

### Contact

- **Security Team**: security@osint-rce.example.com
- **Emergency**: +1-XXX-XXX-XXXX (24/7)
- **Status Page**: https://status.osint-rce.example.com

## Secure Configuration

### Required Production Settings

```env
# .env.production
ENVIRONMENT=production
DEBUG=false
LOG_LEVEL=WARNING

# Database
DATABASE_URL=postgresql://user:pass@host:5432/db?sslmode=require
POSTGRES_SSL_MODE=require

# Redis
REDIS_URL=rediss://:pass@host:6379/0
REDIS_SSL=true

# Security
SECRET_KEY=<32-byte-random-key>
ALGORITHM=RS256
JWT_PUBLIC_KEY=<public-key>
JWT_PRIVATE_KEY=<private-key>

# CORS
CORS_ORIGINS=https://app.example.com

# Rate Limiting
RATE_LIMIT_REQUESTS=100
RATE_LIMIT_WINDOW=60

# Security Headers
SECURE_HEADERS=true
HSTS_MAX_AGE=31536000
```

### Security Headers

```nginx
# Nginx security headers
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
```

## Vulnerability Management

### Patch Schedule

| Severity | SLA | Action |
|----------|-----|--------|
| Critical | 24 hours | Emergency patch |
| High | 72 hours | Priority patch |
| Medium | 14 days | Scheduled patch |
| Low | 30 days | Next release |

### Dependency Policy

- **Direct dependencies**: Pinned to exact versions
- **Transitive dependencies**: Locked via `pip-tools` / `npm ci`
- **Updates**: Weekly automated PRs via Dependabot
- **Review**: Security team reviews CVE impact before merge

## Security Training

All contributors must complete:
1. Secure Code Review Training (annual)
2. OWASP Top 10 Awareness (annual)
3. Incident Response Drill (quarterly)
4. Threat Modeling Workshop (annual)

## References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [CWE Top 25](https://cwe.mitre.org/top25/)
- [BSIMM](https://www.bsimm.com/)

---

*This document is reviewed quarterly. Last updated: 2024-01-15*