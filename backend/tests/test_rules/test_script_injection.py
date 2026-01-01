"""Tests for ScriptInjectionRule."""

import pytest
from app.rules.github_actions.script_injection import ScriptInjectionRule
from app.parsers.yaml_parser import YAMLParser


class TestScriptInjectionRule:
    """Test cases for script injection rule."""

    def test_detects_issue_title_injection(self):
        """Test detection of issue title in run command."""
        rule = ScriptInjectionRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [issues]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.issue.title }}
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert findings[0].rule_id == "GHA004"
        assert "untrusted input" in findings[0].description.lower()

    def test_detects_pr_body_injection(self):
        """Test detection of PR body in run command."""
        rule = ScriptInjectionRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "PR Body: ${{ github.event.pull_request.body }}"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert findings[0].rule_id == "GHA004"

    def test_no_finding_for_safe_env_var_usage(self):
        """Test no finding when using environment variables."""
        rule = ScriptInjectionRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [issues]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Safe usage
        env:
          ISSUE_TITLE: ${{ github.event.issue.title }}
        run: echo "$ISSUE_TITLE"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        # Should not find injection in env var usage
        assert len(findings) == 0
