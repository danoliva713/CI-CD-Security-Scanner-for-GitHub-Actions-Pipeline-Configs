"""Rule to detect risky self-hosted runner usage."""

from typing import List, Optional, Any
from app.rules.base import Rule, Finding, Severity


class SelfHostedRunnersRule(Rule):
    """Detects workflows using self-hosted runners without proper constraints."""

    def __init__(self):
        super().__init__(
            rule_id="GHA005",
            title="Self-Hosted Runner Risk",
            severity=Severity.HIGH,
            description="Workflow uses self-hosted runners which may pose security risks",
            references=[
                "https://docs.github.com/en/actions/hosting-your-own-runners/about-self-hosted-runners#self-hosted-runner-security",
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

        # Check if workflow can be triggered by PRs
        on_config = parsed_content.get("on") or parsed_content.get(True)
        can_run_on_pr = False

        if isinstance(on_config, dict):
            if "pull_request" in on_config or "pull_request_target" in on_config:
                can_run_on_pr = True
        elif isinstance(on_config, list):
            if "pull_request" in on_config or "pull_request_target" in on_config:
                can_run_on_pr = True
        elif isinstance(on_config, str):
            if on_config in ["pull_request", "pull_request_target"]:
                can_run_on_pr = True

        jobs = parsed_content.get("jobs", {})
        if not isinstance(jobs, dict):
            return findings

        for job_name, job_data in jobs.items():
            if not isinstance(job_data, dict):
                continue

            runs_on = job_data.get("runs-on")
            if not runs_on:
                continue

            is_selfhosted = False
            has_labels = False

            # Check if using self-hosted runner
            if isinstance(runs_on, str):
                if runs_on == "self-hosted":
                    is_selfhosted = True
            elif isinstance(runs_on, list):
                if "self-hosted" in runs_on:
                    is_selfhosted = True
                    has_labels = len(runs_on) > 1

            if is_selfhosted:
                line_num = self._find_line_number(raw_content, f"{job_name}:")
                severity = Severity.CRITICAL if can_run_on_pr else Severity.HIGH

                if can_run_on_pr and not has_labels:
                    findings.append(
                        self.create_finding(
                            file_path=file_path,
                            line_number=line_num,
                            description=(
                                f"Job '{job_name}' uses self-hosted runner and can run on pull requests"
                            ),
                            why_matters=(
                                "Self-hosted runners on pull requests are dangerous because:\n"
                                "1. Malicious PRs can execute arbitrary code on your infrastructure\n"
                                "2. They can steal secrets from the runner environment\n"
                                "3. They can pivot to other systems accessible from the runner\n"
                                "4. They persist between runs, allowing persistent backdoors"
                            ),
                            how_to_fix=(
                                "Options:\n\n"
                                "1. Use GitHub-hosted runners for public repositories:\n"
                                f"   {job_name}:\n"
                                "     runs-on: ubuntu-latest\n\n"
                                "2. If self-hosted runners are required:\n"
                                "   - Disable on pull_request triggers\n"
                                "   - Use ephemeral runners that are destroyed after each job\n"
                                "   - Require approval for PR workflows\n"
                                "   - Use specific labels to isolate runners:\n"
                                f"     runs-on: [self-hosted, linux, secure-isolated]"
                            ),
                        )
                    )
                elif not has_labels:
                    findings.append(
                        self.create_finding(
                            file_path=file_path,
                            line_number=line_num,
                            description=(
                                f"Job '{job_name}' uses self-hosted runner without specific labels"
                            ),
                            why_matters=(
                                "Using only 'self-hosted' label means the job can run on any self-hosted "
                                "runner in your organization. This can lead to jobs running on inappropriate "
                                "infrastructure or lateral movement between environments."
                            ),
                            how_to_fix=(
                                "Use specific labels to constrain which runners can execute the job:\n\n"
                                f"{job_name}:\n"
                                "  runs-on: [self-hosted, linux, production-approved]"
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
