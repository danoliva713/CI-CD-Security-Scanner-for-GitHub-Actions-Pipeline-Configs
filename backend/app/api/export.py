"""Export API endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.services import ExporterService

router = APIRouter()


def get_exporter_service() -> ExporterService:
    """Get exporter service instance."""
    return ExporterService()


@router.get("/{scan_id}")
def export_scan(
    scan_id: int,
    format: str = Query("json", regex="^(sarif|json|csv)$"),
    db: Session = Depends(get_db),
    exporter: ExporterService = Depends(get_exporter_service),
):
    """
    Export scan results in specified format.

    Args:
        scan_id: Scan ID
        format: Export format (sarif, json, csv)
        db: Database session
        exporter: Exporter service

    Returns:
        Exported data in requested format
    """
    try:
        if format == "sarif":
            data = exporter.export_sarif(db, scan_id)
            return JSONResponse(content=data)
        elif format == "json":
            data = exporter.export_json(db, scan_id)
            return JSONResponse(content=data)
        elif format == "csv":
            data = exporter.export_csv(db, scan_id)
            return PlainTextResponse(content=data, media_type="text/csv")
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported format: {format}")
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
