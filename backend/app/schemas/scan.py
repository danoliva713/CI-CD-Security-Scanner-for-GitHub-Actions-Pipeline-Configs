"""Scan schemas."""

from datetime import datetime
from typing import List, Optional
from enum import Enum
from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    """Scan status enumeration."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Strictness(str, Enum):
    """Strictness level enumeration."""

    BASELINE = "baseline"
    STRICT = "strict"


class ScanCreate(BaseModel):
    """Schema for creating a new scan."""

    repo_path: str = Field(..., description="Path to repository within /repos")
    file_types: Optional[List[str]] = Field(
        default=None,
        description="File types to scan (workflows, makefiles, pipeline_configs, all)",
    )
    strictness: Strictness = Field(default=Strictness.BASELINE)

    class Config:
        use_enum_values = True


class ScanSummary(BaseModel):
    """Summary counts for a scan."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    total: int = 0


class ScanResponse(BaseModel):
    """Schema for scan response."""

    id: int
    repo_path: str
    status: ScanStatus
    created_at: datetime
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    file_types: Optional[str] = None
    strictness: str
    files_scanned: int
    summary: ScanSummary

    class Config:
        from_attributes = True

    @classmethod
    def from_orm_with_summary(cls, scan):
        """Create response with summary counts."""
        return cls(
            id=scan.id,
            repo_path=scan.repo_path,
            status=scan.status,
            created_at=scan.created_at,
            completed_at=scan.completed_at,
            error_message=scan.error_message,
            file_types=scan.file_types,
            strictness=scan.strictness,
            files_scanned=scan.files_scanned,
            summary=ScanSummary(
                critical=scan.critical_count,
                high=scan.high_count,
                medium=scan.medium_count,
                low=scan.low_count,
                info=scan.info_count,
                total=(
                    scan.critical_count
                    + scan.high_count
                    + scan.medium_count
                    + scan.low_count
                    + scan.info_count
                ),
            ),
        )
