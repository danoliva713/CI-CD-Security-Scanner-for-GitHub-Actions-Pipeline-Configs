"""Tests for DangerousPRTriggersRule."""

import pytest
from app.rules.github_actions.dangerous_triggers import DangerousPRTriggersRule
from app.parsers.yaml_parser import YAMLParser


class TestDangerousPRTriggersRule:
    """Test cases for dangerous PR triggers rule."""

    def test_detects_pull_request_target_with_checkout(self):
        """Test detection of pull_request_target with PR checkout."""
        rule = DangerousPRTriggersRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [pull_request_target]
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.ref }}
      - run: echo "test"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert any("pull_request_target" in f.description for f in findings)
        assert findings[0].severity.value == "critical"

    def test_detects_workflow_run_trigger(self):
        """Test detection of workflow_run trigger."""
        rule = DangerousPRTriggersRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on:
  workflow_run:
    workflows: ["Build"]
    types: [completed]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo "test"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert any("workflow_run" in f.description for f in findings)

    def test_no_finding_for_safe_pull_request(self):
        """Test no finding for safe pull_request trigger."""
        rule = DangerousPRTriggersRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: echo "test"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        # Should not find issues with regular pull_request
        pr_target_findings = [f for f in findings if "pull_request_target" in f.description]
        assert len(pr_target_findings) == 0
