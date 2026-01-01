"""Rule to detect overly broad permissions in GitHub Actions workflows."""

from typing import List, Optional, Any
from app.rules.base import Rule, Finding, Severity


class BroadPermissionsRule(Rule):
    """Detects workflows with overly broad permissions."""

    def __init__(self):
        super().__init__(
            rule_id="GHA002",
            title="Overly Broad Permissions",
            severity=Severity.MEDIUM,
            description="Workflow has overly broad GITHUB_TOKEN permissions",
            references=[
                "https://docs.github.com/en/actions/security-guides/automatic-token-authentication#permissions-for-the-github_token",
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

        # Check top-level permissions
        permissions = parsed_content.get("permissions")

        if permissions is None:
            # No permissions specified - default is read-all for some events
            line_num = 1
            findings.append(
                self.create_finding(
                    file_path=file_path,
                    line_number=line_num,
                    description="No permissions specified, using default permissions",
                    why_matters=(
                        "When permissions are not explicitly set, workflows get default permissions "
                        "which may be broader than necessary. This violates the principle of least privilege."
                    ),
                    how_to_fix=(
                        "Add explicit permissions at the workflow or job level:\n\n"
                        "permissions:\n"
                        "  contents: read  # or specific permissions needed\n\n"
                        "Or use minimal permissions:\n\n"
                        "permissions: read-all  # or\n"
                        "permissions: {}  # no permissions"
                    ),
                )
            )
        elif isinstance(permissions, str):
            if permissions == "write-all":
                line_num = self._find_line_number(raw_content, "permissions:")
                findings.append(
                    self.create_finding(
                        file_path=file_path,
                        line_number=line_num,
                        description="Workflow has 'write-all' permissions",
                        why_matters=(
                            "Granting 'write-all' permissions gives the workflow broad access to "
                            "repository resources, increasing the impact if the workflow is compromised."
                        ),
                        how_to_fix=(
                            "Use specific permissions instead:\n\n"
                            "permissions:\n"
                            "  contents: write\n"
                            "  pull-requests: write\n"
                            "  # Add only the permissions you need"
                        ),
                    )
                )
        elif isinstance(permissions, dict):
            # Check for overly broad individual permissions
            broad_scopes = []
            for scope, level in permissions.items():
                if level == "write" and scope in ["contents", "packages", "deployments"]:
                    broad_scopes.append(scope)

            if broad_scopes:
                line_num = self._find_line_number(raw_content, "permissions:")
                findings.append(
                    self.create_finding(
                        file_path=file_path,
                        line_number=line_num,
                        description=f"Workflow has write permissions for: {', '.join(broad_scopes)}",
                        why_matters=(
                            "Write permissions for sensitive scopes should be carefully reviewed. "
                            "Ensure these permissions are necessary for the workflow's function."
                        ),
                        how_to_fix=(
                            "Review if these write permissions are necessary:\n"
                            "- Use read permissions where possible\n"
                            "- Limit write permissions to specific jobs that need them\n"
                            "- Consider using environment protection rules"
                        ),
                    )
                )

        # Check job-level permissions
        jobs = parsed_content.get("jobs", {})
        if isinstance(jobs, dict):
            for job_name, job_data in jobs.items():
                if not isinstance(job_data, dict):
                    continue

                job_perms = job_data.get("permissions")
                if isinstance(job_perms, str) and job_perms == "write-all":
                    line_num = self._find_line_number(raw_content, f"{job_name}:")
                    findings.append(
                        self.create_finding(
                            file_path=file_path,
                            line_number=line_num,
                            description=f"Job '{job_name}' has 'write-all' permissions",
                            why_matters=(
                                "Job-level 'write-all' permissions grant broad access. "
                                "Each job should have minimal required permissions."
                            ),
                            how_to_fix=(
                                "Specify only required permissions for this job:\n\n"
                                f"{job_name}:\n"
                                "  permissions:\n"
                                "    contents: write  # example\n"
                                "  # rest of job config"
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
