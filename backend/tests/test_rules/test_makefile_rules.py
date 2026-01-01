"""Tests for Makefile rules."""

import pytest
from app.rules.makefile.risky_commands import RiskyCommandsRule
from app.parsers.makefile_parser import MakefileParser


class TestMakefileRules:
    """Test cases for Makefile security rules."""

    def test_detects_curl_pipe_bash(self):
        """Test detection of curl | bash."""
        rule = RiskyCommandsRule()
        parser = MakefileParser()

        makefile_content = """
install:
\tcurl https://example.com/install.sh | bash
"""

        parsed = parser.parse_file.__wrapped__(parser, makefile_content)
        findings = rule.evaluate("Makefile", (parser.extract_targets(makefile_content), makefile_content), makefile_content)

        assert len(findings) > 0
        assert any("curl" in f.description.lower() for f in findings)
        assert findings[0].severity.value == "critical"

    def test_detects_wget_pipe_sh(self):
        """Test detection of wget | sh."""
        rule = RiskyCommandsRule()
        parser = MakefileParser()

        makefile_content = """
install:
\twget -O- https://example.com/install.sh | sh
"""

        parsed = parser.extract_targets(makefile_content)
        findings = rule.evaluate("Makefile", (parsed, makefile_content), makefile_content)

        assert len(findings) > 0
        assert any("wget" in f.description.lower() for f in findings)

    def test_detects_chmod_777(self):
        """Test detection of chmod 777."""
        rule = RiskyCommandsRule()
        parser = MakefileParser()

        makefile_content = """
setup:
\tchmod 777 /tmp/data
"""

        parsed = parser.extract_targets(makefile_content)
        findings = rule.evaluate("Makefile", (parsed, makefile_content), makefile_content)

        assert len(findings) > 0
        assert any("777" in f.description for f in findings)

    def test_detects_sudo_usage(self):
        """Test detection of sudo usage."""
        rule = RiskyCommandsRule()
        parser = MakefileParser()

        makefile_content = """
install:
\tsudo apt-get install package
"""

        parsed = parser.extract_targets(makefile_content)
        findings = rule.evaluate("Makefile", (parsed, makefile_content), makefile_content)

        assert len(findings) > 0
        assert any("sudo" in f.description.lower() for f in findings)

    def test_detects_http_download(self):
        """Test detection of HTTP (non-HTTPS) downloads."""
        rule = RiskyCommandsRule()
        parser = MakefileParser()

        makefile_content = """
download:
\tcurl http://example.com/file.tar.gz -o file.tar.gz
"""

        parsed = parser.extract_targets(makefile_content)
        findings = rule.evaluate("Makefile", (parsed, makefile_content), makefile_content)

        assert len(findings) > 0
        assert any("http" in f.description.lower() for f in findings)

    def test_no_finding_for_https(self):
        """Test no finding for HTTPS downloads."""
        rule = RiskyCommandsRule()
        parser = MakefileParser()

        makefile_content = """
download:
\tcurl https://example.com/file.tar.gz -o file.tar.gz
\tsha256sum file.tar.gz
"""

        parsed = parser.extract_targets(makefile_content)
        findings = rule.evaluate("Makefile", (parsed, makefile_content), makefile_content)

        # Should not flag HTTPS downloads
        http_findings = [f for f in findings if "unencrypted http" in f.description.lower()]
        assert len(http_findings) == 0
