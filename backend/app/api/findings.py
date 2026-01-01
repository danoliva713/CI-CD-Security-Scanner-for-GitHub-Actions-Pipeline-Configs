"""Findings API endpoints."""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas import FindingResponse, FindingDetail
from app.services import ScannerService

router = APIRouter()


def get_scanner_service() -> ScannerService:
    """Get scanner service instance."""
    return ScannerService()


@router.get("/scan/{scan_id}", response_model=List[FindingResponse])
def get_scan_findings(
    scan_id: int,
    severity: Optional[str] = Query(None, description="Filter by severity"),
    rule_id: Optional[str] = Query(None, description="Filter by rule ID"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    scanner: ScannerService = Depends(get_scanner_service),
):
    """
    Get findings for a scan with optional filters.

    Args:
        scan_id: Scan ID
        severity: Filter by severity (critical, high, medium, low, info)
        rule_id: Filter by rule ID
        limit: Maximum number of findings to return
        offset: Offset for pagination
        db: Database session
        scanner: Scanner service

    Returns:
        List of findings
    """
    findings = scanner.get_findings(
        db=db,
        scan_id=scan_id,
        severity=severity,
        rule_id=rule_id,
        limit=limit,
        offset=offset,
    )
    return findings


@router.get("/{finding_id}", response_model=FindingDetail)
def get_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    scanner: ScannerService = Depends(get_scanner_service),
):
    """
    Get a finding by ID.

    Args:
        finding_id: Finding ID
        db: Database session
        scanner: Scanner service

    Returns:
        Finding details
    """
    finding = scanner.get_finding(db, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")

    return finding
