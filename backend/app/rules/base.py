"""Base rule class and finding structure."""

from typing import List, Optional, Any, Dict
from dataclasses import dataclass
from abc import ABC, abstractmethod
from enum import Enum


class Severity(str, Enum):
    """Severity levels for findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    """Represents a security finding."""

    rule_id: str
    rule_title: str
    severity: Severity
    file_path: str
    line_number: Optional[int]
    description: str
    why_matters: str
    how_to_fix: str
    code_excerpt: Optional[str] = None
    line_end: Optional[int] = None
    references: Optional[List[str]] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary."""
        return {
            "rule_id": self.rule_id,
            "rule_title": self.rule_title,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "line_end": self.line_end,
            "description": self.description,
            "why_matters": self.why_matters,
            "how_to_fix": self.how_to_fix,
            "code_excerpt": self.code_excerpt,
            "references": self.references,
        }


class Rule(ABC):
    """Base class for security rules."""

    def __init__(
        self,
        rule_id: str,
        title: str,
        severity: Severity,
        description: str,
        references: Optional[List[str]] = None,
    ):
        """
        Initialize a rule.

        Args:
            rule_id: Unique identifier for the rule
            title: Human-readable title
            severity: Default severity level
            description: Description of what the rule checks
            references: List of reference URLs
        """
        self.rule_id = rule_id
        self.title = title
        self.severity = severity
        self.description = description
        self.references = references or []

    @abstractmethod
    def applies_to(self, file_type: str) -> bool:
        """
        Check if this rule applies to the given file type.

        Args:
            file_type: Type of file (workflow, makefile, pipeline_config)

        Returns:
            True if rule applies, False otherwise
        """
        pass

    @abstractmethod
    def evaluate(
        self,
        file_path: str,
        parsed_content: Optional[Any],
        raw_content: str,
    ) -> List[Finding]:
        """
        Evaluate the rule against file content.

        Args:
            file_path: Path to the file being analyzed
            parsed_content: Parsed content (YAML dict, Makefile targets, etc.)
            raw_content: Raw file content as string

        Returns:
            List of findings
        """
        pass

    def create_finding(
        self,
        file_path: str,
        line_number: Optional[int],
        description: str,
        why_matters: str,
        how_to_fix: str,
        code_excerpt: Optional[str] = None,
        line_end: Optional[int] = None,
    ) -> Finding:
        """
        Create a finding for this rule.

        Args:
            file_path: Path to the file
            line_number: Line number where issue was found
            description: Specific description for this finding
            why_matters: Explanation of why this matters
            how_to_fix: Remediation guidance
            code_excerpt: Code excerpt showing the issue
            line_end: End line number for multi-line findings

        Returns:
            Finding object
        """
        return Finding(
            rule_id=self.rule_id,
            rule_title=self.title,
            severity=self.severity,
            file_path=file_path,
            line_number=line_number,
            description=description,
            why_matters=why_matters,
            how_to_fix=how_to_fix,
            code_excerpt=code_excerpt,
            line_end=line_end,
            references=self.references,
        )
