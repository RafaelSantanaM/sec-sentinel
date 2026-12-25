from fastapi import APIRouter

from secsentinel.api.v1.endpoints import ai, auth, intel, scans, submissions

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(auth.router)
api_v1_router.include_router(intel.router)
api_v1_router.include_router(scans.router)
api_v1_router.include_router(submissions.router)
api_v1_router.include_router(ai.router)
