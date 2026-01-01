"""Finding model."""

from sqlalchemy import Column, Integer, String, Text, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base


class Finding(Base):
    """Finding represents a security issue found during a scan."""

    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)

    # Rule information
    rule_id = Column(String, nullable=False, index=True)
    rule_title = Column(String, nullable=False)
    severity = Column(String, nullable=False, index=True)  # critical, high, medium, low, info

    # Location
    file_path = Column(String, nullable=False)
    line_number = Column(Integer, nullable=True)
    line_end = Column(Integer, nullable=True)

    # Details
    description = Column(Text, nullable=False)
    why_matters = Column(Text, nullable=True)
    how_to_fix = Column(Text, nullable=True)
    code_excerpt = Column(Text, nullable=True)
    references = Column(Text, nullable=True)  # JSON string of reference URLs

    # Relationships
    scan = relationship("Scan", back_populates="findings")
