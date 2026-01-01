"""Rule to detect risky commands in Makefiles."""

import re
from typing import List, Optional, Any
from app.rules.base import Rule, Finding, Severity


class RiskyCommandsRule(Rule):
    """Detects risky commands in Makefiles."""

    def __init__(self):
        super().__init__(
            rule_id="MAK001",
            title="Risky Command in Makefile",
            severity=Severity.HIGH,
            description="Makefile contains potentially dangerous commands",
            references=[
                "https://www.gnu.org/software/make/manual/html_node/index.html",
            ],
        )

        # Define risky patterns and their descriptions
        self.risky_patterns = [
            {
                "pattern": r"curl\s+.*\|\s*(bash|sh|zsh)",
                "severity": Severity.CRITICAL,
                "title": "Piping curl to shell",
                "description": "Downloading and executing scripts directly from the internet",
                "why_matters": (
                    "Piping curl output directly to a shell (curl ... | bash) executes arbitrary "
                    "code from the internet without inspection. If the URL is compromised or "
                    "serves malicious content, it will execute on your system."
                ),
                "how_to_fix": (
                    "Download the script first, verify its integrity, then execute:\n\n"
                    "Bad:\n"
                    "  curl https://example.com/script.sh | bash\n\n"
                    "Good:\n"
                    "  curl -o script.sh https://example.com/script.sh\n"
                    "  # Verify checksum\n"
                    "  echo 'expected-sha256 script.sh' | sha256sum -c\n"
                    "  chmod +x script.sh\n"
                    "  ./script.sh"
                ),
            },
            {
                "pattern": r"wget\s+.*-O\s*-\s*.*\|\s*(bash|sh|zsh)",
                "severity": Severity.CRITICAL,
                "title": "Piping wget to shell",
                "description": "Downloading and executing scripts directly from the internet",
                "why_matters": (
                    "Similar to curl | bash, this downloads and executes code without verification."
                ),
                "how_to_fix": (
                    "Download, verify, then execute:\n\n"
                    "Bad:\n"
                    "  wget -O- https://example.com/script.sh | bash\n\n"
                    "Good:\n"
                    "  wget -O script.sh https://example.com/script.sh\n"
                    "  # Verify checksum\n"
                    "  sha256sum script.sh\n"
                    "  chmod +x script.sh\n"
                    "  ./script.sh"
                ),
            },
            {
                "pattern": r"chmod\s+777",
                "severity": Severity.MEDIUM,
                "title": "Overly permissive file permissions",
                "description": "Setting file permissions to 777 (world-writable)",
                "why_matters": (
                    "chmod 777 makes files readable, writable, and executable by everyone. "
                    "This can allow unauthorized users to modify critical files or inject malicious code."
                ),
                "how_to_fix": (
                    "Use minimal necessary permissions:\n\n"
                    "Bad:\n"
                    "  chmod 777 file.sh\n\n"
                    "Good:\n"
                    "  chmod 755 file.sh  # rwxr-xr-x\n"
                    "  # or\n"
                    "  chmod u+x file.sh  # Add execute for owner only"
                ),
            },
            {
                "pattern": r"\bsudo\b(?!\s+-n)",
                "severity": Severity.MEDIUM,
                "title": "Sudo usage in build",
                "description": "Using sudo in build/CI context",
                "why_matters": (
                    "Using sudo in build contexts can:\n"
                    "1. Create files with wrong ownership\n"
                    "2. Bypass security controls\n"
                    "3. Indicate architectural issues\n"
                    "4. Fail in CI environments without sudo access"
                ),
                "how_to_fix": (
                    "Avoid sudo in builds:\n"
                    "- Use user-level package managers\n"
                    "- Use containers with proper permissions\n"
                    "- If sudo is required, document why and use sudo -n to fail if password needed"
                ),
            },
            {
                "pattern": r"(AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|GH_TOKEN|GITHUB_TOKEN|API_KEY|SECRET_KEY)\s*=\s*['\"]?[\w\-/+=]{20,}['\"]?",
                "severity": Severity.CRITICAL,
                "title": "Hardcoded credentials",
                "description": "Potential hardcoded credentials in Makefile",
                "why_matters": (
                    "Hardcoded credentials in Makefiles:\n"
                    "1. Are visible to anyone with repository access\n"
                    "2. Appear in git history even if removed\n"
                    "3. Cannot be rotated easily\n"
                    "4. May be accidentally shared"
                ),
                "how_to_fix": (
                    "Use environment variables:\n\n"
                    "Bad:\n"
                    "  AWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE\n\n"
                    "Good:\n"
                    "  # Require credentials via environment\n"
                    "  ifndef AWS_SECRET_ACCESS_KEY\n"
                    "    $(error AWS_SECRET_ACCESS_KEY not set)\n"
                    "  endif"
                ),
            },
            {
                "pattern": r"curl\s+.*http://(?!localhost|127\.0\.0\.1)",
                "severity": Severity.LOW,
                "title": "Unencrypted HTTP download",
                "description": "Downloading over unencrypted HTTP",
                "why_matters": (
                    "HTTP connections are unencrypted and can be intercepted or modified by "
                    "attackers (man-in-the-middle attacks), potentially injecting malicious content."
                ),
                "how_to_fix": (
                    "Use HTTPS:\n\n"
                    "Bad:\n"
                    "  curl http://example.com/file.tar.gz\n\n"
                    "Good:\n"
                    "  curl https://example.com/file.tar.gz"
                ),
            },
            {
                "pattern": r"wget\s+.*http://(?!localhost|127\.0\.0\.1)",
                "severity": Severity.LOW,
                "title": "Unencrypted HTTP download",
                "description": "Downloading over unencrypted HTTP",
                "why_matters": (
                    "HTTP connections can be intercepted or modified by attackers."
                ),
                "how_to_fix": (
                    "Use HTTPS:\n\n"
                    "Bad:\n"
                    "  wget http://example.com/file.tar.gz\n\n"
                    "Good:\n"
                    "  wget https://example.com/file.tar.gz"
                ),
            },
            {
                "pattern": r"rm\s+-rf\s+/",
                "severity": Severity.CRITICAL,
                "title": "Dangerous recursive delete",
                "description": "Potentially destructive rm -rf command",
                "why_matters": (
                    "Commands like 'rm -rf /' or 'rm -rf /*' can destroy the entire filesystem. "
                    "Even with safeguards, these patterns indicate dangerous operations."
                ),
                "how_to_fix": (
                    "Use specific paths and verify before deleting:\n\n"
                    "Bad:\n"
                    "  rm -rf /tmp/*\n\n"
                    "Good:\n"
                    "  rm -rf ./build  # Use relative paths\n"
                    "  # Or verify the path\n"
                    "  @[ -n \"$(BUILD_DIR)\" ] || (echo \"BUILD_DIR not set\" && exit 1)\n"
                    "  rm -rf $(BUILD_DIR)"
                ),
            },
        ]

    def applies_to(self, file_type: str) -> bool:
        return file_type == "makefile"

    def evaluate(
        self,
        file_path: str,
        parsed_content: Optional[Any],
        raw_content: str,
    ) -> List[Finding]:
        findings = []

        # parsed_content for Makefile is (targets, content)
        if not parsed_content:
            return findings

        targets, content = parsed_content

        # Check each risky pattern
        for pattern_info in self.risky_patterns:
            pattern = pattern_info["pattern"]
            matches = re.finditer(pattern, content, re.MULTILINE | re.IGNORECASE)

            for match in matches:
                # Find line number
                line_num = content[:match.start()].count("\n") + 1
                matched_text = match.group(0)

                # Extract code excerpt
                lines = content.split("\n")
                start_line = max(0, line_num - 2)
                end_line = min(len(lines), line_num + 1)
                code_excerpt = "\n".join(lines[start_line:end_line])

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        rule_title=pattern_info["title"],
                        severity=pattern_info["severity"],
                        file_path=file_path,
                        line_number=line_num,
                        description=pattern_info["description"],
                        why_matters=pattern_info["why_matters"],
                        how_to_fix=pattern_info["how_to_fix"],
                        code_excerpt=code_excerpt,
                        references=self.references,
                    )
                )

        return findings
