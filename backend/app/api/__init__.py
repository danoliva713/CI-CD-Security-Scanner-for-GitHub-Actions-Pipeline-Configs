"""API routes."""

from fastapi import APIRouter
from app.api import scans, findings, export as export_routes

api_router = APIRouter()

api_router.include_router(scans.router, prefix="/scans", tags=["scans"])
api_router.include_router(findings.router, prefix="/findings", tags=["findings"])
api_router.include_router(export_routes.router, prefix="/export", tags=["export"])

__all__ = ["api_router"]
