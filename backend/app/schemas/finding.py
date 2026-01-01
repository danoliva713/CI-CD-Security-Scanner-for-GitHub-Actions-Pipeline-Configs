"""Finding schemas."""

from typing import Optional, List
from enum import Enum
from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Severity level enumeration."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingResponse(BaseModel):
    """Schema for finding response."""

    id: int
    scan_id: int
    rule_id: str
    rule_title: str
    severity: Severity
    file_path: str
    line_number: Optional[int] = None
    line_end: Optional[int] = None
    description: str

    class Config:
        from_attributes = True
        use_enum_values = True


class FindingDetail(BaseModel):
    """Detailed schema for finding with full information."""

    id: int
    scan_id: int
    rule_id: str
    rule_title: str
    severity: Severity
    file_path: str
    line_number: Optional[int] = None
    line_end: Optional[int] = None
    description: str
    why_matters: Optional[str] = None
    how_to_fix: Optional[str] = None
    code_excerpt: Optional[str] = None
    references: Optional[str] = None

    class Config:
        from_attributes = True
        use_enum_values = True
