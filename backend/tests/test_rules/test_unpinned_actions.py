"""Tests for UnpinnedActionsRule."""

import pytest
from app.rules.github_actions.unpinned_actions import UnpinnedActionsRule
from app.parsers.yaml_parser import YAMLParser


class TestUnpinnedActionsRule:
    """Test cases for unpinned actions rule."""

    def test_detects_unpinned_action_with_tag(self):
        """Test detection of action pinned with tag."""
        rule = UnpinnedActionsRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert findings[0].rule_id == "GHA001"
        assert "actions/checkout@v3" in findings[0].description

    def test_no_finding_for_pinned_action(self):
        """Test no finding for properly pinned action."""
        rule = UnpinnedActionsRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@7884fcad6b5194764deef5b895a372960a9c963d
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        # Should not find any issues with commit SHA pinning
        unpinned_findings = [f for f in findings if "checkout" in f.description]
        assert len(unpinned_findings) == 0

    def test_detects_multiple_unpinned_actions(self):
        """Test detection of multiple unpinned actions."""
        rule = UnpinnedActionsRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-node@v3
      - uses: actions/cache@v3
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) >= 3
        assert all(f.rule_id == "GHA001" for f in findings)
