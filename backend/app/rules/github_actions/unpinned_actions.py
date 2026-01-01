"""Rule to detect unpinned GitHub Actions."""

import re
from typing import List, Optional, Any
from app.rules.base import Rule, Finding, Severity


class UnpinnedActionsRule(Rule):
    """Detects GitHub Actions that are not pinned to a commit SHA."""

    def __init__(self):
        super().__init__(
            rule_id="GHA001",
            title="Unpinned GitHub Action",
            severity=Severity.HIGH,
            description="GitHub Actions should be pinned to a full commit SHA for security",
            references=[
                "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-third-party-actions",
            ],
        )

    def applies_to(self, file_type: str) -> bool:
        return file_type == "workflow"

    def evaluate(
        self,
        file_path: str,
        parsed_content: Optional[Any],
        raw_content: str,
    ) -> List[Finding]:
        findings = []

        if not parsed_content or not isinstance(parsed_content, dict):
            return findings

        jobs = parsed_content.get("jobs", {})
        if not isinstance(jobs, dict):
            return findings

        for job_name, job_data in jobs.items():
            if not isinstance(job_data, dict):
                continue

            steps = job_data.get("steps", [])
            if not isinstance(steps, list):
                continue

            for step_idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue

                uses = step.get("uses")
                if not uses:
                    continue

                # Check if action is pinned to a commit SHA
                if self._is_unpinned(uses):
                    line_num = self._find_line_number(raw_content, uses)
                    code_excerpt = self._extract_code_excerpt(raw_content, line_num)

                    findings.append(
                        self.create_finding(
                            file_path=file_path,
                            line_number=line_num,
                            description=f"Action '{uses}' is not pinned to a commit SHA",
                            why_matters=(
                                "Using unpinned actions or version tags allows the action maintainer "
                                "to update the code at that tag, potentially introducing malicious code. "
                                "Pinning to a specific commit SHA ensures the action code cannot change."
                            ),
                            how_to_fix=(
                                f"Pin the action to a specific commit SHA:\n\n"
                                f"Before:\n  uses: {uses}\n\n"
                                f"After:\n  uses: {self._get_pinned_example(uses)}\n\n"
                                f"Note: Find the latest commit SHA from the action's repository."
                            ),
                            code_excerpt=code_excerpt,
                        )
                    )

        return findings

    def _is_unpinned(self, uses: str) -> bool:
        """Check if an action reference is unpinned."""
        if not uses or "@" not in uses:
            return True

        # Extract the ref part after @
        ref = uses.split("@", 1)[1]

        # Check if it's a commit SHA (40 hex characters)
        if re.match(r"^[a-f0-9]{40}$", ref):
            return False

        # Anything else (tags, branches) is considered unpinned
        return True

    def _get_pinned_example(self, uses: str) -> str:
        """Get an example of a pinned action."""
        parts = uses.split("@")
        if len(parts) == 2:
            return f"{parts[0]}@a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0  # {parts[1]}"
        return uses

    def _find_line_number(self, content: str, search_str: str) -> Optional[int]:
        """Find the line number of a string in content."""
        lines = content.split("\n")
        for i, line in enumerate(lines, 1):
            if search_str in line:
                return i
        return None

    def _extract_code_excerpt(self, content: str, line_num: Optional[int]) -> Optional[str]:
        """Extract a code excerpt around the line number."""
        if not line_num:
            return None

        lines = content.split("\n")
        start = max(0, line_num - 2)
        end = min(len(lines), line_num + 1)

        return "\n".join(lines[start:end])
