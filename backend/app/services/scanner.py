"""Scanner service for analyzing repositories."""

import os
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime
from sqlalchemy.orm import Session

from app.models import Scan, Finding
from app.schemas import ScanCreate
from app.parsers import YAMLParser, MakefileParser
from app.rules import get_all_rules
from app.rules.base import Finding as RuleFinding


class ScannerService:
    """Service for scanning repositories for security issues."""

    def __init__(self, repos_base_path: str = "/repos"):
        """
        Initialize scanner service.

        Args:
            repos_base_path: Base path where repositories are mounted
        """
        self.repos_base_path = repos_base_path
        self.yaml_parser = YAMLParser()
        self.makefile_parser = MakefileParser()
        self.rules = get_all_rules()

    def create_scan(self, db: Session, scan_request: ScanCreate) -> Scan:
        """
        Create a new scan record.

        Args:
            db: Database session
            scan_request: Scan creation request

        Returns:
            Created scan record
        """
        # Create scan record
        scan = Scan(
            repo_path=scan_request.repo_path,
            status="pending",
            file_types=",".join(scan_request.file_types) if scan_request.file_types else "all",
            strictness=scan_request.strictness.value,
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        return scan

    def run_scan(self, db: Session, scan_id: int) -> Scan:
        """
        Run a security scan on a repository.

        Args:
            db: Database session
            scan_id: ID of the scan to run

        Returns:
            Updated scan record
        """
        # Get scan record
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise ValueError(f"Scan {scan_id} not found")

        try:
            # Update status to running
            scan.status = "running"
            db.commit()

            # Resolve repository path
            repo_path = Path(self.repos_base_path) / scan.repo_path.lstrip("/")
            if not repo_path.exists():
                raise ValueError(f"Repository path does not exist: {repo_path}")

            # Determine which file types to scan
            file_types = scan.file_types.split(",") if scan.file_types else ["all"]
            if "all" in file_types:
                file_types = ["workflows", "makefiles", "pipeline_configs"]

            # Discover files
            files_to_scan = self._discover_files(repo_path, file_types)
            scan.files_scanned = len(files_to_scan)

            # Analyze files
            all_findings = []
            for file_path, file_type in files_to_scan:
                findings = self._analyze_file(file_path, file_type)
                all_findings.extend(findings)

            # Store findings
            severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

            for finding in all_findings:
                # Create finding record
                finding_record = Finding(
                    scan_id=scan.id,
                    rule_id=finding.rule_id,
                    rule_title=finding.rule_title,
                    severity=finding.severity.value,
                    file_path=str(finding.file_path),
                    line_number=finding.line_number,
                    line_end=finding.line_end,
                    description=finding.description,
                    why_matters=finding.why_matters,
                    how_to_fix=finding.how_to_fix,
                    code_excerpt=finding.code_excerpt,
                    references=",".join(finding.references) if finding.references else None,
                )
                db.add(finding_record)

                # Update severity counts
                severity_counts[finding.severity.value] += 1

            # Update scan with results
            scan.status = "completed"
            scan.completed_at = datetime.utcnow()
            scan.critical_count = severity_counts["critical"]
            scan.high_count = severity_counts["high"]
            scan.medium_count = severity_counts["medium"]
            scan.low_count = severity_counts["low"]
            scan.info_count = severity_counts["info"]

            db.commit()
            db.refresh(scan)

            return scan

        except Exception as e:
            # Update scan with error
            scan.status = "failed"
            scan.error_message = str(e)
            scan.completed_at = datetime.utcnow()
            db.commit()
            raise

    def _discover_files(
        self, repo_path: Path, file_types: List[str]
    ) -> List[Tuple[Path, str]]:
        """
        Discover files to scan in the repository.

        Args:
            repo_path: Path to repository
            file_types: Types of files to discover

        Returns:
            List of (file_path, file_type) tuples
        """
        files = []

        # Discover GitHub Actions workflows
        if "workflows" in file_types:
            workflows_dir = repo_path / ".github" / "workflows"
            if workflows_dir.exists():
                for workflow_file in workflows_dir.glob("*.yml"):
                    files.append((workflow_file, "workflow"))
                for workflow_file in workflows_dir.glob("*.yaml"):
                    files.append((workflow_file, "workflow"))

        # Discover Makefiles
        if "makefiles" in file_types:
            for makefile in repo_path.rglob("Makefile"):
                files.append((makefile, "makefile"))
            for makefile in repo_path.rglob("makefile"):
                files.append((makefile, "makefile"))

        # Discover pipeline config files
        if "pipeline_configs" in file_types:
            pipeline_patterns = [
                "oneflow.yaml", "oneflow.yml",
                "cicd_oneflow.yaml", "cicd_oneflow.yml",
                "mpaas.yaml", "mpaas.yml",
            ]
            for pattern in pipeline_patterns:
                for config_file in repo_path.rglob(pattern):
                    files.append((config_file, "pipeline_config"))

        return files

    def _analyze_file(self, file_path: Path, file_type: str) -> List[RuleFinding]:
        """
        Analyze a single file for security issues.

        Args:
            file_path: Path to the file
            file_type: Type of file (workflow, makefile, pipeline_config)

        Returns:
            List of findings
        """
        findings = []

        # Read file content
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                raw_content = f.read()
        except Exception as e:
            return findings

        # Parse file based on type
        parsed_content = None
        if file_type == "workflow" or file_type == "pipeline_config":
            parsed_content, error = self.yaml_parser.parse_string(raw_content)
        elif file_type == "makefile":
            parsed_content = self.makefile_parser.parse_file(file_path)

        # Run applicable rules
        for rule in self.rules:
            if rule.applies_to(file_type):
                try:
                    rule_findings = rule.evaluate(
                        file_path=str(file_path),
                        parsed_content=parsed_content,
                        raw_content=raw_content,
                    )
                    findings.extend(rule_findings)
                except Exception as e:
                    # Log error but continue with other rules
                    print(f"Error running rule {rule.rule_id} on {file_path}: {e}")

        return findings

    def get_scan(self, db: Session, scan_id: int) -> Optional[Scan]:
        """
        Get a scan by ID.

        Args:
            db: Database session
            scan_id: Scan ID

        Returns:
            Scan record or None
        """
        return db.query(Scan).filter(Scan.id == scan_id).first()

    def list_scans(self, db: Session, limit: int = 100, offset: int = 0) -> List[Scan]:
        """
        List all scans.

        Args:
            db: Database session
            limit: Maximum number of scans to return
            offset: Offset for pagination

        Returns:
            List of scan records
        """
        return db.query(Scan).order_by(Scan.created_at.desc()).limit(limit).offset(offset).all()

    def get_findings(
        self,
        db: Session,
        scan_id: int,
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Finding]:
        """
        Get findings for a scan with optional filters.

        Args:
            db: Database session
            scan_id: Scan ID
            severity: Filter by severity
            rule_id: Filter by rule ID
            limit: Maximum number of findings to return
            offset: Offset for pagination

        Returns:
            List of finding records
        """
        query = db.query(Finding).filter(Finding.scan_id == scan_id)

        if severity:
            query = query.filter(Finding.severity == severity)

        if rule_id:
            query = query.filter(Finding.rule_id == rule_id)

        return query.order_by(Finding.id).limit(limit).offset(offset).all()

    def get_finding(self, db: Session, finding_id: int) -> Optional[Finding]:
        """
        Get a finding by ID.

        Args:
            db: Database session
            finding_id: Finding ID

        Returns:
            Finding record or None
        """
        return db.query(Finding).filter(Finding.id == finding_id).first()
