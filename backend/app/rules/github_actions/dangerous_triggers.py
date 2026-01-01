"""Rule to detect dangerous PR triggers in GitHub Actions."""

from typing import List, Optional, Any
from app.rules.base import Rule, Finding, Severity


class DangerousPRTriggersRule(Rule):
    """Detects dangerous pull request triggers that could expose secrets."""

    def __init__(self):
        super().__init__(
            rule_id="GHA003",
            title="Dangerous Pull Request Trigger",
            severity=Severity.CRITICAL,
            description="Workflow uses pull_request_target or other dangerous triggers",
            references=[
                "https://securitylab.github.com/research/github-actions-preventing-pwn-requests/",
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

        on_config = parsed_content.get("on") or parsed_content.get(True)
        if not on_config:
            return findings

        # Check for pull_request_target
        has_pr_target = False
        has_checkout_pr = False
        has_write_perms = False

        if isinstance(on_config, dict):
            if "pull_request_target" in on_config:
                has_pr_target = True
        elif isinstance(on_config, list):
            if "pull_request_target" in on_config:
                has_pr_target = True

        if has_pr_target:
            # Check if workflow checks out PR code
            jobs = parsed_content.get("jobs", {})
            if isinstance(jobs, dict):
                for job_name, job_data in jobs.items():
                    if not isinstance(job_data, dict):
                        continue

                    steps = job_data.get("steps", [])
                    if not isinstance(steps, list):
                        continue

                    for step in steps:
                        if not isinstance(step, dict):
                            continue

                        # Check for checkout action with PR ref
                        uses = step.get("uses", "")
                        if "actions/checkout" in uses:
                            with_config = step.get("with", {})
                            if isinstance(with_config, dict):
                                ref = with_config.get("ref", "")
                                if "github.event.pull_request" in str(ref):
                                    has_checkout_pr = True

                    # Check for write permissions
                    job_perms = job_data.get("permissions")
                    if job_perms == "write-all":
                        has_write_perms = True
                    elif isinstance(job_perms, dict):
                        for perm, level in job_perms.items():
                            if level == "write":
                                has_write_perms = True
                                break

            # Check workflow-level permissions
            workflow_perms = parsed_content.get("permissions")
            if workflow_perms == "write-all":
                has_write_perms = True
            elif isinstance(workflow_perms, dict):
                for perm, level in workflow_perms.items():
                    if level == "write":
                        has_write_perms = True
                        break

            # Create findings based on what we found
            line_num = self._find_line_number(raw_content, "pull_request_target")

            if has_checkout_pr and has_write_perms:
                findings.append(
                    self.create_finding(
                        file_path=file_path,
                        line_number=line_num,
                        description=(
                            "Workflow uses pull_request_target with PR code checkout and write permissions"
                        ),
                        why_matters=(
                            "pull_request_target runs in the context of the base repository and has access "
                            "to secrets. Checking out untrusted PR code with write permissions allows "
                            "malicious PRs to exfiltrate secrets or modify repository content."
                        ),
                        how_to_fix=(
                            "Options to fix:\n\n"
                            "1. Use 'pull_request' trigger instead if you don't need write permissions:\n"
                            "   on:\n"
                            "     pull_request:\n\n"
                            "2. If you need pull_request_target, don't checkout PR code:\n"
                            "   - Remove the checkout step, or\n"
                            "   - Don't specify a ref (defaults to base branch)\n\n"
                            "3. Use minimal permissions:\n"
                            "   permissions:\n"
                            "     contents: read"
                        ),
                    )
                )
            elif has_checkout_pr:
                findings.append(
                    self.create_finding(
                        file_path=file_path,
                        line_number=line_num,
                        description="Workflow uses pull_request_target with PR code checkout",
                        why_matters=(
                            "pull_request_target runs with access to secrets. Checking out untrusted "
                            "PR code could allow secret exfiltration through malicious code."
                        ),
                        how_to_fix=(
                            "Either:\n"
                            "- Use 'pull_request' trigger instead, or\n"
                            "- Don't checkout PR code (remove ref parameter), or\n"
                            "- Add approval requirements before running"
                        ),
                    )
                )

        # Check for workflow_run trigger without proper guards
        if isinstance(on_config, dict) and "workflow_run" in on_config:
            line_num = self._find_line_number(raw_content, "workflow_run")
            findings.append(
                self.create_finding(
                    file_path=file_path,
                    line_number=line_num,
                    description="Workflow uses workflow_run trigger",
                    why_matters=(
                        "workflow_run can be triggered by pull requests and runs with elevated "
                        "privileges. Ensure proper validation of the triggering workflow."
                    ),
                    how_to_fix=(
                        "Add guards to validate the triggering workflow:\n"
                        "- Check workflow conclusion\n"
                        "- Validate inputs\n"
                        "- Use minimal permissions"
                    ),
                )
            )

        return findings

    def _find_line_number(self, content: str, search_str: str) -> Optional[int]:
        """Find the line number of a string in content."""
        lines = content.split("\n")
        for i, line in enumerate(lines, 1):
            if search_str in line:
                return i
        return None
