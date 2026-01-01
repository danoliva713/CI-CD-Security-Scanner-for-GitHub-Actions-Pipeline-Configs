"""Tests for BroadPermissionsRule."""

import pytest
from app.rules.github_actions.broad_permissions import BroadPermissionsRule
from app.parsers.yaml_parser import YAMLParser


class TestBroadPermissionsRule:
    """Test cases for broad permissions rule."""

    def test_detects_missing_permissions(self):
        """Test detection of missing permissions."""
        rule = BroadPermissionsRule()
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

        assert len(findings) > 0
        assert any("No permissions specified" in f.description for f in findings)

    def test_detects_write_all_permissions(self):
        """Test detection of write-all permissions."""
        rule = BroadPermissionsRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo "test"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert any("write-all" in f.description for f in findings)

    def test_no_finding_for_minimal_permissions(self):
        """Test no finding for minimal permissions."""
        rule = BroadPermissionsRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo "test"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        # Should not have critical findings about missing permissions
        critical_findings = [f for f in findings if "write-all" in f.description]
        assert len(critical_findings) == 0
