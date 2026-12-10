from fastapi import APIRouter

from app.api.v1.endpoints import auth, assets, vulnerabilities, risk, osint, users, rce_scanner

api_router = APIRouter()

api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(users.router, prefix="/users", tags=["Users"])
api_router.include_router(assets.router, prefix="/assets", tags=["Assets"])
api_router.include_router(vulnerabilities.router, prefix="/vulnerabilities", tags=["Vulnerabilities"])
api_router.include_router(risk.router, prefix="/risk", tags=["Risk Assessment"])
api_router.include_router(osint.router, prefix="/osint", tags=["OSINT"])
api_router.include_router(rce_scanner.router, prefix="/rce", tags=["RCE Scanner"])