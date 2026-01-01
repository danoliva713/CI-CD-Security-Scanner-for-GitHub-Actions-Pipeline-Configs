"""Rule to detect script injection vulnerabilities in GitHub Actions."""

import re
from typing import List, Optional, Any
from app.rules.base import Rule, Finding, Severity


class ScriptInjectionRule(Rule):
    """Detects potential script injection vulnerabilities."""

    def __init__(self):
        super().__init__(
            rule_id="GHA004",
            title="Script Injection Risk",
            severity=Severity.HIGH,
            description="Workflow may be vulnerable to script injection",
            references=[
                "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections",
            ],
        )

        # Dangerous context variables that can be controlled by attackers
        self.dangerous_contexts = [
            r"\$\{\{\s*github\.event\.issue\.title",
            r"\$\{\{\s*github\.event\.issue\.body",
            r"\$\{\{\s*github\.event\.pull_request\.title",
            r"\$\{\{\s*github\.event\.pull_request\.body",
            r"\$\{\{\s*github\.event\.comment\.body",
            r"\$\{\{\s*github\.event\.review\.body",
            r"\$\{\{\s*github\.event\.review_comment\.body",
            r"\$\{\{\s*github\.event\.pages.*\.page_name",
            r"\$\{\{\s*github\.event\.commits.*\.message",
            r"\$\{\{\s*github\.event\.head_commit\.message",
            r"\$\{\{\s*github\.head_ref",
            r"\$\{\{\s*github\.event\.pull_request\.head\.ref",
        ]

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

                # Check 'run' commands for dangerous context usage
                run_cmd = step.get("run")
                if run_cmd and isinstance(run_cmd, str):
                    for pattern in self.dangerous_contexts:
                        if re.search(pattern, run_cmd):
                            line_num = self._find_line_number(raw_content, run_cmd[:50])
                            code_excerpt = self._extract_code_excerpt(raw_content, line_num)

                            findings.append(
                                self.create_finding(
                                    file_path=file_path,
                                    line_number=line_num,
                                    description=(
                                        f"Script uses untrusted input directly in 'run' command"
                                    ),
                                    why_matters=(
                                        "Using untrusted user input (from PR titles, issue comments, etc.) "
                                        "directly in shell commands allows attackers to inject arbitrary "
                                        "commands. For example, a PR title containing `'; rm -rf / #` "
                                        "could execute destructive commands."
                                    ),
                                    how_to_fix=(
                                        "Use an environment variable instead:\n\n"
                                        "Bad:\n"
                                        "  run: echo ${{ github.event.issue.title }}\n\n"
                                        "Good:\n"
                                        "  env:\n"
                                        "    ISSUE_TITLE: ${{ github.event.issue.title }}\n"
                                        "  run: echo \"$ISSUE_TITLE\"\n\n"
                                        "Environment variables are not subject to script injection."
                                    ),
                                    code_excerpt=code_excerpt,
                                )
                            )
                            break  # Only report once per step

        return findings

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
        end = min(len(lines), line_num + 3)

        return "\n".join(lines[start:end])
