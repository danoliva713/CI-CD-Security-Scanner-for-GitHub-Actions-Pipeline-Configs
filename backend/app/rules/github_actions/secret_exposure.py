"""Rule to detect potential secret exposure in GitHub Actions."""

import re
from typing import List, Optional, Any
from app.rules.base import Rule, Finding, Severity


class SecretExposureRule(Rule):
    """Detects patterns that could lead to secret exposure."""

    def __init__(self):
        super().__init__(
            rule_id="GHA006",
            title="Potential Secret Exposure",
            severity=Severity.HIGH,
            description="Workflow may expose secrets inappropriately",
            references=[
                "https://docs.github.com/en/actions/security-guides/encrypted-secrets",
            ],
        )

        # Patterns that suggest secrets might be exposed
        self.exposure_patterns = [
            (r"echo.*\$\{\{\s*secrets\.", "Echoing secrets to logs"),
            (r"print.*\$\{\{\s*secrets\.", "Printing secrets to logs"),
            (r"console\.log.*\$\{\{\s*secrets\.", "Logging secrets to console"),
            (r"curl.*\$\{\{\s*secrets\.", "Sending secrets in curl command"),
            (r"wget.*\$\{\{\s*secrets\.", "Sending secrets in wget command"),
        ]

        # Dangerous environment variable patterns
        self.env_patterns = [
            r"AWS_SECRET_ACCESS_KEY\s*:",
            r"AWS_ACCESS_KEY_ID\s*:",
            r"GH_TOKEN\s*:",
            r"GITHUB_TOKEN\s*:",
            r"DOCKER_PASSWORD\s*:",
            r"NPM_TOKEN\s*:",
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

        # Check for actions/checkout with persist-credentials: true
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

                    # Check for checkout with persist-credentials
                    uses = step.get("uses", "")
                    if "actions/checkout" in uses:
                        with_config = step.get("with", {})
                        if isinstance(with_config, dict):
                            persist = with_config.get("persist-credentials")
                            if persist is True or persist == "true":
                                line_num = self._find_line_number(raw_content, "persist-credentials")
                                findings.append(
                                    self.create_finding(
                                        file_path=file_path,
                                        line_number=line_num,
                                        description=(
                                            "actions/checkout uses persist-credentials: true"
                                        ),
                                        why_matters=(
                                            "When persist-credentials is true, the GITHUB_TOKEN is persisted "
                                            "in the local git config. Subsequent steps can access this token, "
                                            "and malicious code could exfiltrate it."
                                        ),
                                        how_to_fix=(
                                            "Set persist-credentials to false:\n\n"
                                            "- uses: actions/checkout@v4\n"
                                            "  with:\n"
                                            "    persist-credentials: false"
                                        ),
                                    )
                                )

                    # Check for exposure patterns in run commands
                    run_cmd = step.get("run")
                    if run_cmd and isinstance(run_cmd, str):
                        for pattern, description in self.exposure_patterns:
                            if re.search(pattern, run_cmd, re.IGNORECASE):
                                line_num = self._find_line_number(raw_content, run_cmd[:50])
                                findings.append(
                                    self.create_finding(
                                        file_path=file_path,
                                        line_number=line_num,
                                        description=description,
                                        why_matters=(
                                            "Secrets printed to logs are visible to anyone with access to "
                                            "workflow run logs. Even if GitHub masks secrets, there are ways "
                                            "to bypass masking (encoding, etc.)."
                                        ),
                                        how_to_fix=(
                                            "Never echo, print, or log secrets. If you need to debug:\n"
                                            "- Use secret length/presence checks instead\n"
                                            "- Use secure secret scanning tools\n"
                                            "- Test with dummy values locally"
                                        ),
                                    )
                                )
                                break

                # Check environment variables
                env = job_data.get("env", {})
                if isinstance(env, dict):
                    for env_var, value in env.items():
                        for pattern in self.env_patterns:
                            if re.match(pattern, env_var, re.IGNORECASE):
                                # Check if value is a secret reference
                                if isinstance(value, str) and "secrets." not in value:
                                    line_num = self._find_line_number(raw_content, f"{env_var}:")
                                    findings.append(
                                        self.create_finding(
                                            file_path=file_path,
                                            line_number=line_num,
                                            description=(
                                                f"Sensitive environment variable '{env_var}' may not use secrets"
                                            ),
                                            why_matters=(
                                                "Hardcoding sensitive credentials in workflow files exposes them "
                                                "to anyone with repository access. They also appear in git history."
                                            ),
                                            how_to_fix=(
                                                f"Use GitHub secrets:\n\n"
                                                f"env:\n"
                                                f"  {env_var}: ${{{{ secrets.{env_var} }}}}"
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
