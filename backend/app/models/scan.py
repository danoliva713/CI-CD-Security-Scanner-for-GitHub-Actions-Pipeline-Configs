"""Scan model."""

from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Text
from sqlalchemy.orm import relationship
from app.database import Base


class Scan(Base):
    """Scan represents a security scan of a repository."""

    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    repo_path = Column(String, nullable=False)
    status = Column(String, default="pending")  # pending, running, completed, failed
    created_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    error_message = Column(Text, nullable=True)

    # Scan options
    file_types = Column(String, nullable=True)  # JSON string of file types
    strictness = Column(String, default="baseline")  # baseline, strict

    # Summary counts
    critical_count = Column(Integer, default=0)
    high_count = Column(Integer, default=0)
    medium_count = Column(Integer, default=0)
    low_count = Column(Integer, default=0)
    info_count = Column(Integer, default=0)

    # Files scanned
    files_scanned = Column(Integer, default=0)

    # Relationships
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
