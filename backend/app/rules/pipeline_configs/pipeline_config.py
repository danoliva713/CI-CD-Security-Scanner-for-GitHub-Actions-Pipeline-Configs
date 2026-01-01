"""Rule to analyze pipeline configuration files (oneflow, cicd_oneflow, mpaas)."""

from typing import List, Optional, Any
from app.rules.base import Rule, Finding, Severity


class PipelineConfigRule(Rule):
    """Analyzes pipeline configuration files for security issues."""

    def __init__(self):
        super().__init__(
            rule_id="PIPE001",
            title="Pipeline Configuration Security Issue",
            severity=Severity.MEDIUM,
            description="Pipeline configuration may have security concerns",
            references=[],
        )

    def applies_to(self, file_type: str) -> bool:
        return file_type == "pipeline_config"

    def evaluate(
        self,
        file_path: str,
        parsed_content: Optional[Any],
        raw_content: str,
    ) -> List[Finding]:
        findings = []

        if not parsed_content or not isinstance(parsed_content, dict):
            # If we can't parse it, flag for manual review
            findings.append(
                self.create_finding(
                    file_path=file_path,
                    line_number=1,
                    description="Unable to parse pipeline configuration file",
                    why_matters=(
                        "This pipeline configuration file could not be parsed as YAML. "
                        "Manual review is recommended to ensure security best practices."
                    ),
                    how_to_fix=(
                        "Review the file manually for:\n"
                        "- Hardcoded credentials\n"
                        "- Missing approval gates for production\n"
                        "- Use of 'latest' tags\n"
                        "- Missing artifact integrity checks"
                    ),
                )
            )
            return findings

        # Check for common security issues in pipeline configs
        self._check_deployment_approval(file_path, parsed_content, raw_content, findings)
        self._check_image_tags(file_path, parsed_content, raw_content, findings)
        self._check_credentials(file_path, parsed_content, raw_content, findings)
        self._check_artifact_integrity(file_path, parsed_content, raw_content, findings)

        return findings

    def _check_deployment_approval(
        self, file_path: str, config: dict, raw_content: str, findings: List[Finding]
    ):
        """Check if production deployments have approval gates."""
        # Look for deployment/environment configurations
        deploy_keys = ["deploy", "deployment", "deployments", "environments", "stages"]
        prod_patterns = ["prod", "production", "live", "main"]

        for key in deploy_keys:
            if key in config:
                deploy_config = config[key]
                if isinstance(deploy_config, dict):
                    for env_name, env_config in deploy_config.items():
                        # Check if this looks like a production environment
                        is_prod = any(pattern in str(env_name).lower() for pattern in prod_patterns)

                        if is_prod and isinstance(env_config, dict):
                            # Look for approval-related keys
                            approval_keys = ["approval", "approve", "manual", "gate", "review"]
                            has_approval = any(
                                approval_key in str(env_config).lower()
                                for approval_key in approval_keys
                            )

                            if not has_approval:
                                line_num = self._find_line_number(raw_content, env_name)
                                findings.append(
                                    self.create_finding(
                                        file_path=file_path,
                                        line_number=line_num,
                                        description=f"Production environment '{env_name}' lacks approval gate",
                                        why_matters=(
                                            "Production deployments without approval gates can lead to "
                                            "unauthorized or accidental deployments, potentially causing "
                                            "outages or security incidents."
                                        ),
                                        how_to_fix=(
                                            "Add an approval requirement:\n\n"
                                            f"{env_name}:\n"
                                            "  approval: required\n"
                                            "  # or\n"
                                            "  manual_approval: true"
                                        ),
                                    )
                                )

    def _check_image_tags(
        self, file_path: str, config: dict, raw_content: str, findings: List[Finding]
    ):
        """Check for use of 'latest' or mutable image tags."""
        # Recursively search for image references
        def find_images(obj, path=""):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if key in ["image", "container", "docker"]:
                        if isinstance(value, str) and ":latest" in value:
                            line_num = self._find_line_number(raw_content, value)
                            findings.append(
                                self.create_finding(
                                    file_path=file_path,
                                    line_number=line_num,
                                    description=f"Image uses 'latest' tag: {value}",
                                    why_matters=(
                                        "Using 'latest' or other mutable tags means the actual image "
                                        "can change without notice, breaking reproducibility and "
                                        "potentially introducing vulnerabilities."
                                    ),
                                    how_to_fix=(
                                        "Use specific version tags or digest pinning:\n\n"
                                        "Bad:\n"
                                        f"  image: {value}\n\n"
                                        "Good:\n"
                                        f"  image: {value.replace(':latest', ':1.2.3')}\n"
                                        "  # or use digest\n"
                                        f"  image: {value.split(':')[0]}@sha256:abcdef..."
                                    ),
                                )
                            )
                    else:
                        find_images(value, f"{path}.{key}")
            elif isinstance(obj, list):
                for item in obj:
                    find_images(item, path)

        find_images(config)

    def _check_credentials(
        self, file_path: str, config: dict, raw_content: str, findings: List[Finding]
    ):
        """Check for potential hardcoded credentials."""
        # Look for credential-related keys with string values that look like secrets
        credential_keys = [
            "password", "secret", "token", "key", "credential",
            "api_key", "apikey", "access_key", "private_key"
        ]

        def check_obj(obj, path=""):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    # Check if key name suggests credentials
                    if any(cred in key.lower() for cred in credential_keys):
                        # If value is a plain string (not a reference), it might be hardcoded
                        if isinstance(value, str) and len(value) > 10:
                            # Check if it looks like a reference (e.g., ${VAR}, {{secret}})
                            if not any(pattern in value for pattern in ["${", "{{", "$("]):
                                line_num = self._find_line_number(raw_content, key)
                                findings.append(
                                    self.create_finding(
                                        file_path=file_path,
                                        line_number=line_num,
                                        description=f"Potential hardcoded credential in field '{key}'",
                                        why_matters=(
                                            "Hardcoded credentials in configuration files are visible "
                                            "to anyone with repository access and appear in git history."
                                        ),
                                        how_to_fix=(
                                            "Use secret references:\n\n"
                                            "Bad:\n"
                                            f"  {key}: actual-secret-value\n\n"
                                            "Good:\n"
                                            f"  {key}: ${{{{ secrets.{key.upper()} }}}}\n"
                                            "  # or\n"
                                            f"  {key}: ${{{key.upper()}}}"
                                        ),
                                    )
                                )
                    else:
                        check_obj(value, f"{path}.{key}")
            elif isinstance(obj, list):
                for item in obj:
                    check_obj(item, path)

        check_obj(config)

    def _check_artifact_integrity(
        self, file_path: str, config: dict, raw_content: str, findings: List[Finding]
    ):
        """Check if artifact integrity verification is configured."""
        # Look for build/artifact sections
        artifact_keys = ["artifact", "artifacts", "build", "package"]
        integrity_keys = ["checksum", "hash", "sha", "signature", "verify", "attestation", "provenance"]

        for key in artifact_keys:
            if key in config:
                artifact_config = config[key]
                if isinstance(artifact_config, dict):
                    # Check if integrity verification is mentioned
                    has_integrity = any(
                        integrity_key in str(artifact_config).lower()
                        for integrity_key in integrity_keys
                    )

                    if not has_integrity:
                        line_num = self._find_line_number(raw_content, f"{key}:")
                        findings.append(
                            self.create_finding(
                                file_path=file_path,
                                line_number=line_num,
                                description=f"No artifact integrity verification found in '{key}' section",
                                why_matters=(
                                    "Without integrity verification (checksums, signatures), artifacts "
                                    "could be tampered with during storage or transfer, leading to "
                                    "supply chain attacks."
                                ),
                                how_to_fix=(
                                    "Add integrity verification:\n\n"
                                    f"{key}:\n"
                                    "  checksum: sha256\n"
                                    "  # or\n"
                                    "  signature: required\n"
                                    "  # or\n"
                                    "  provenance: true"
                                ),
                            )
                        )

    def _find_line_number(self, content: str, search_str: str) -> Optional[int]:
        """Find the line number of a string in content."""
        lines = content.split("\n")
        for i, line in enumerate(lines, 1):
            if search_str in line:
                return i
        return 1  # Default to line 1 if not found
