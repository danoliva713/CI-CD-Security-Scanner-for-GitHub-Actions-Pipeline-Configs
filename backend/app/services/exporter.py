"""Export service for generating reports in various formats."""

import json
import csv
from io import StringIO
from typing import List, Dict, Any
from sqlalchemy.orm import Session

from app.models import Scan, Finding


class ExporterService:
    """Service for exporting scan results."""

    def export_sarif(self, db: Session, scan_id: int) -> Dict[str, Any]:
        """
        Export scan results in SARIF format.

        SARIF (Static Analysis Results Interchange Format) is a standard format
        for static analysis tool output.

        Args:
            db: Database session
            scan_id: Scan ID

        Returns:
            SARIF document as dictionary
        """
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise ValueError(f"Scan {scan_id} not found")

        findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()

        # Build SARIF document
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "PipelineShield",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/pipelineshield/pipelineshield",
                            "rules": self._get_sarif_rules(findings),
                        }
                    },
                    "results": self._get_sarif_results(findings),
                    "properties": {
                        "scan_id": scan.id,
                        "repo_path": scan.repo_path,
                        "created_at": scan.created_at.isoformat() if scan.created_at else None,
                        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                    },
                }
            ],
        }

        return sarif

    def export_json(self, db: Session, scan_id: int) -> Dict[str, Any]:
        """
        Export scan results in JSON format.

        Args:
            db: Database session
            scan_id: Scan ID

        Returns:
            JSON document as dictionary
        """
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise ValueError(f"Scan {scan_id} not found")

        findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()

        return {
            "scan": {
                "id": scan.id,
                "repo_path": scan.repo_path,
                "status": scan.status,
                "created_at": scan.created_at.isoformat() if scan.created_at else None,
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                "files_scanned": scan.files_scanned,
                "summary": {
                    "critical": scan.critical_count,
                    "high": scan.high_count,
                    "medium": scan.medium_count,
                    "low": scan.low_count,
                    "info": scan.info_count,
                    "total": (
                        scan.critical_count
                        + scan.high_count
                        + scan.medium_count
                        + scan.low_count
                        + scan.info_count
                    ),
                },
            },
            "findings": [
                {
                    "id": f.id,
                    "rule_id": f.rule_id,
                    "rule_title": f.rule_title,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "line_end": f.line_end,
                    "description": f.description,
                    "why_matters": f.why_matters,
                    "how_to_fix": f.how_to_fix,
                    "code_excerpt": f.code_excerpt,
                    "references": f.references.split(",") if f.references else [],
                }
                for f in findings
            ],
        }

    def export_csv(self, db: Session, scan_id: int) -> str:
        """
        Export scan results in CSV format.

        Args:
            db: Database session
            scan_id: Scan ID

        Returns:
            CSV content as string
        """
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise ValueError(f"Scan {scan_id} not found")

        findings = db.query(Finding).filter(Finding.scan_id == scan_id).all()

        # Create CSV
        output = StringIO()
        writer = csv.writer(output)

        # Write header
        writer.writerow([
            "Finding ID",
            "Rule ID",
            "Rule Title",
            "Severity",
            "File Path",
            "Line Number",
            "Description",
            "Why It Matters",
            "How to Fix",
            "References",
        ])

        # Write findings
        for f in findings:
            writer.writerow([
                f.id,
                f.rule_id,
                f.rule_title,
                f.severity,
                f.file_path,
                f.line_number or "",
                f.description,
                f.why_matters or "",
                f.how_to_fix or "",
                f.references or "",
            ])

        return output.getvalue()

    def _get_sarif_rules(self, findings: List[Finding]) -> List[Dict[str, Any]]:
        """
        Extract unique rules from findings for SARIF format.

        Args:
            findings: List of findings

        Returns:
            List of SARIF rule objects
        """
        rules_dict = {}

        for finding in findings:
            if finding.rule_id not in rules_dict:
                rules_dict[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.rule_title,
                    "shortDescription": {
                        "text": finding.rule_title,
                    },
                    "fullDescription": {
                        "text": finding.description,
                    },
                    "help": {
                        "text": finding.how_to_fix or "No remediation guidance available.",
                    },
                    "properties": {
                        "security-severity": self._severity_to_score(finding.severity),
                    },
                }

                if finding.references:
                    refs = finding.references.split(",")
                    rules_dict[finding.rule_id]["helpUri"] = refs[0]

        return list(rules_dict.values())

    def _get_sarif_results(self, findings: List[Finding]) -> List[Dict[str, Any]]:
        """
        Convert findings to SARIF results format.

        Args:
            findings: List of findings

        Returns:
            List of SARIF result objects
        """
        results = []

        for finding in findings:
            result = {
                "ruleId": finding.rule_id,
                "level": self._severity_to_level(finding.severity),
                "message": {
                    "text": finding.description,
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.file_path,
                            },
                        }
                    }
                ],
            }

            # Add line number if available
            if finding.line_number:
                result["locations"][0]["physicalLocation"]["region"] = {
                    "startLine": finding.line_number,
                }
                if finding.line_end:
                    result["locations"][0]["physicalLocation"]["region"]["endLine"] = finding.line_end

            # Add code snippet if available
            if finding.code_excerpt:
                result["locations"][0]["physicalLocation"]["region"] = result["locations"][0]["physicalLocation"].get("region", {})
                result["locations"][0]["physicalLocation"]["region"]["snippet"] = {
                    "text": finding.code_excerpt,
                }

            results.append(result)

        return results

    def _severity_to_level(self, severity: str) -> str:
        """
        Convert severity to SARIF level.

        Args:
            severity: Severity string

        Returns:
            SARIF level (error, warning, note)
        """
        severity_map = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "warning",
            "info": "note",
        }
        return severity_map.get(severity.lower(), "warning")

    def _severity_to_score(self, severity: str) -> str:
        """
        Convert severity to numeric score for SARIF.

        Args:
            severity: Severity string

        Returns:
            Numeric score as string
        """
        score_map = {
            "critical": "9.0",
            "high": "7.0",
            "medium": "5.0",
            "low": "3.0",
            "info": "1.0",
        }
        return score_map.get(severity.lower(), "5.0")
