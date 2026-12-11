# OSINT-RCE-Enterprise

![CI/CD Pipeline](https://github.com/Shashank24-06-2026/OSINT-RCE-Enterprise/actions/workflows/ci-cd.yml/badge.svg)
![Security Scan](https://github.com/Shashank24-06-2026/OSINT-RCE-Enterprise/actions/workflows/ci-cd.yml/badge.svg?event=security-scan)
![Dependabot](https://github.com/Shashank24-06-2026/OSINT-RCE-Enterprise/actions/workflows/dependabot-auto-merge.yml/badge.svg)
![License](https://img.shields.io/github/license/Shashank24-06-2026/OSINT-RCE-Enterprise)
![Python Version](https://img.shields.io/badge/python-3.11+-blue)
![Node Version](https://img.shields.io/badge/node-20+-green)
![Docker](https://img.shields.io/badge/docker-ready-blue)

Enterprise-grade Open Source Intelligence (OSINT) platform with Risk & Compliance Engine (RCE) capabilities. Built for security teams, auditors, and compliance officers to discover, assess, and manage organizational risk across digital assets.

## Features

### Core Capabilities
- **Asset Discovery & Management** - Continuous discovery of internet-facing assets
- **Vulnerability Intelligence** - Real-time CVE tracking, exploit availability, and threat context
- **Risk Assessment Engine** - CVSS-based scoring with business context enrichment
- **Compliance Mapping** - Automated mapping to frameworks (NIST, ISO 27001, SOC 2, GDPR)
- **Threat Modeling** - Attack surface analysis and threat scenario generation

### Technical Stack
- **Frontend**: React 18 + TypeScript + Tailwind CSS
- **Backend**: FastAPI (Python 3.11) with async SQLAlchemy
- **Database**: PostgreSQL 15 with PostGIS for geospatial queries
- **Cache/Queue**: Redis 7 + Celery for background processing
- **Infrastructure**: Docker, Kubernetes-ready, Nginx reverse proxy
- **CI/CD**: GitHub Actions with security scanning

## Quick Start

### Prerequisites
- Docker 24+ and Docker Compose 2+
- Node.js 20+ (for local frontend development)
- Python 3.11+ (for local backend development)

### Development Setup

1. **Clone and configure environment**
```bash
git clone <repository-url>
cd OSINT-RCE-Enterprise
cp .env.example .env
# Edit .env with your configuration
```

2. **Start all services**
```bash
docker-compose up -d
```

3. **Access the application**
- Frontend: http://localhost:3000
- Backend API: http://localhost:8000
- API Documentation: http://localhost:8000/docs

### Production Deployment

```bash
docker-compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

## Project Structure

```
OSINT-RCE-Enterprise/
├── frontend/                 # React + TypeScript Dashboard
│   ├── src/
│   │   ├── components/      # Reusable UI components
│   │   ├── pages/           # Page components
│   │   ├── hooks/           # Custom React hooks
│   │   ├── utils/           # Utility functions
│   │   ├── types/           # TypeScript definitions
│   │   └── styles/          # Global styles
│   └── public/              # Static assets
│
├── backend/                  # FastAPI Application
│   ├── app/
│   │   ├── api/             # API routes
│   │   │   ├── v1/          # API v1 endpoints
│   │   │   ├── auth/        # Authentication endpoints
│   │   │   ├── osint/       # OSINT endpoints
│   │   │   ├── assets/      # Asset management
│   │   │   ├── vulnerabilities/ # Vulnerability intelligence
│   │   │   └── risk/        # Risk assessment
│   │   ├── core/            # Core configuration
│   │   ├── models/          # SQLAlchemy models
│   │   ├── schemas/         # Pydantic schemas
│   │   ├── services/        # Business logic
│   │   ├── utils/           # Utilities
│   │   └── db/              # Database configuration
│   └── tests/               # Backend tests
│
├── infrastructure/           # Infrastructure as Code
│   ├── docker/              # Docker configurations
│   ├── postgres/            # Database initialization
│   ├── redis/               # Redis configuration
│   └── deployment/          # K8s/Helm charts
│
├── security/                 # Security Documentation
│   ├── architecture/        # Security architecture
│   ├── threat-model/        # Threat models
│   ├── hardening/           # System hardening guides
│   └── testing/             # Security testing procedures
│
├── governance/               # GRC Documentation
│   ├── audit/               # IT Audit procedures
│   ├── grc/                 # Governance, Risk, Compliance
│   ├── risk-register/       # Risk register templates
│   └── compliance/          # Compliance mappings
│
├── docs/                     # Documentation
│   ├── architecture/        # System architecture
│   ├── api/                 # API documentation
│   ├── deployment/          # Deployment guides
│   ├── operations/          # Operations runbook
│   └── user-manual/         # User guides
│
├── tests/                    # Integration/E2E tests
├── .github/workflows/        # CI/CD pipelines
├── Dockerfile                # Multi-stage Docker build
├── docker-compose.yml        # Development compose
├── docker-compose.prod.yml   # Production compose
├── README.md
└── SECURITY.md
```

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `POSTGRES_USER` | Database username | `osint_user` |
| `POSTGRES_PASSWORD` | Database password | Required |
| `REDIS_PASSWORD` | Redis password | Required |
| `SECRET_KEY` | JWT signing key | Required |
| `ENVIRONMENT` | Runtime environment | `development` |
| `CORS_ORIGINS` | Allowed CORS origins | `http://localhost:3000` |

## API Documentation

Once running, visit:
- **Swagger UI**: http://localhost:8000/docs
- **ReDoc**: http://localhost:8000/redoc
- **OpenAPI Spec**: http://localhost:8000/openapi.json

### Key Endpoints

#### Authentication
- `POST /api/v1/auth/login` - User login
- `POST /api/v1/auth/register` - User registration
- `POST /api/v1/auth/refresh` - Token refresh
- `GET /api/v1/auth/me` - Current user info

#### Assets
- `GET /api/v1/assets` - List assets
- `POST /api/v1/assets` - Create asset
- `GET /api/v1/assets/{id}` - Get asset details
- `PUT /api/v1/assets/{id}` - Update asset
- `DELETE /api/v1/assets/{id}` - Delete asset
- `POST /api/v1/assets/{id}/scan` - Trigger scan

#### Vulnerabilities
- `GET /api/v1/vulnerabilities` - List vulnerabilities
- `GET /api/v1/vulnerabilities/{cve_id}` - Get CVE details
- `POST /api/v1/vulnerabilities/sync` - Sync from NVD

#### Risk Assessment
- `GET /api/v1/risk/assets/{asset_id}` - Asset risk score
- `GET /api/v1/risk/portfolio` - Portfolio risk overview
- `POST /api/v1/risk/calculate` - Trigger risk calculation

## Development

### Backend Development
```bash
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

### Frontend Development
```bash
cd frontend
npm install
npm start
```

### Running Tests
```bash
# Backend tests
cd backend && pytest

# Frontend tests
cd frontend && npm test

# Integration tests
docker-compose -f docker-compose.test.yml up --abort-on-container-exit
```

## Security

See [SECURITY.md](SECURITY.md) for:
- Vulnerability disclosure policy
- Security architecture overview
- Threat model
- Hardening guidelines
- Incident response procedures

## Compliance

This platform supports mapping to:
- **NIST CSF** - Cybersecurity Framework
- **ISO 27001** - Information Security Management
- **SOC 2** - Service Organization Control
- **GDPR** - General Data Protection Regulation
- **PCI DSS** - Payment Card Industry Data Security Standard

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Support

- **Documentation**: [docs/](docs/)
- **Issues**: GitHub Issues
- **Security**: security@osint-rce.example.com

## Architecture Overview

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│   Frontend      │────▶│   Backend API   │────▶│   PostgreSQL    │
│   (React/TS)    │     │   (FastAPI)     │     │   (Primary DB)  │
└─────────────────┘     └────────┬────────┘     └─────────────────┘
                                 │
                    ┌────────────┼────────────┐
                    ▼            ▼            ▼
              ┌──────────┐ ┌──────────┐ ┌──────────┐
              │  Redis   │ │  Celery  │ │  Nginx   │
              │ (Cache/  │ │ (Workers)│ │ (Proxy)  │
              │  Queue)  │ │          │ │          │
              └──────────┘ └──────────┘ └──────────┘
```

---

**Built with security and compliance in mind.**