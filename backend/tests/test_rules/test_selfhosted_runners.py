"""Tests for SelfHostedRunnersRule."""

import pytest
from app.rules.github_actions.selfhosted_runners import SelfHostedRunnersRule
from app.parsers.yaml_parser import YAMLParser


class TestSelfHostedRunnersRule:
    """Test cases for self-hosted runners rule."""

    def test_detects_selfhosted_on_pull_request(self):
        """Test detection of self-hosted runner on pull_request."""
        rule = SelfHostedRunnersRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [pull_request]
jobs:
  test:
    runs-on: self-hosted
    steps:
      - run: echo "test"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert findings[0].severity.value == "critical"
        assert "self-hosted" in findings[0].description

    def test_detects_selfhosted_without_labels(self):
        """Test detection of self-hosted runner without specific labels."""
        rule = SelfHostedRunnersRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
jobs:
  test:
    runs-on: self-hosted
    steps:
      - run: echo "test"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert "without specific labels" in findings[0].description

    def test_no_finding_for_github_hosted(self):
        """Test no finding for GitHub-hosted runners."""
        rule = SelfHostedRunnersRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo "test"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) == 0
