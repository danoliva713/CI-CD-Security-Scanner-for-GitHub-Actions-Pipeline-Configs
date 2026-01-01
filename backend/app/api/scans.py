"""Scans API endpoints."""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas import ScanCreate, ScanResponse
from app.services import ScannerService
from app.config import settings

router = APIRouter()


def get_scanner_service() -> ScannerService:
    """Get scanner service instance."""
    return ScannerService(repos_base_path=settings.repos_path)


@router.post("", response_model=ScanResponse, status_code=201)
def create_scan(
    scan_request: ScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    scanner: ScannerService = Depends(get_scanner_service),
):
    """
    Create a new scan and start it in the background.

    Args:
        scan_request: Scan creation request
        background_tasks: FastAPI background tasks
        db: Database session
        scanner: Scanner service

    Returns:
        Created scan
    """
    # Create scan record
    scan = scanner.create_scan(db, scan_request)

    # Start scan in background
    background_tasks.add_task(scanner.run_scan, db, scan.id)

    return ScanResponse.from_orm_with_summary(scan)


@router.get("", response_model=List[ScanResponse])
def list_scans(
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db),
    scanner: ScannerService = Depends(get_scanner_service),
):
    """
    List all scans.

    Args:
        limit: Maximum number of scans to return
        offset: Offset for pagination
        db: Database session
        scanner: Scanner service

    Returns:
        List of scans
    """
    scans = scanner.list_scans(db, limit=limit, offset=offset)
    return [ScanResponse.from_orm_with_summary(scan) for scan in scans]


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    scanner: ScannerService = Depends(get_scanner_service),
):
    """
    Get a scan by ID.

    Args:
        scan_id: Scan ID
        db: Database session
        scanner: Scanner service

    Returns:
        Scan details
    """
    scan = scanner.get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    return ScanResponse.from_orm_with_summary(scan)
