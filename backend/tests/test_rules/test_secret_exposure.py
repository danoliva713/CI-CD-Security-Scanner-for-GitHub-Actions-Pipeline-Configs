"""Tests for SecretExposureRule."""

import pytest
from app.rules.github_actions.secret_exposure import SecretExposureRule
from app.parsers.yaml_parser import YAMLParser


class TestSecretExposureRule:
    """Test cases for secret exposure rule."""

    def test_detects_echo_secret(self):
        """Test detection of echoing secrets."""
        rule = SecretExposureRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ secrets.API_KEY }}
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert "secret" in findings[0].description.lower()

    def test_detects_persist_credentials(self):
        """Test detection of persist-credentials: true."""
        rule = SecretExposureRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
        with:
          persist-credentials: true
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert "persist-credentials" in findings[0].description

    def test_detects_hardcoded_credentials_in_env(self):
        """Test detection of potentially hardcoded credentials."""
        rule = SecretExposureRule()
        yaml_parser = YAMLParser()

        workflow = """
name: Test
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      AWS_SECRET_ACCESS_KEY: hardcoded_secret_value_12345
    steps:
      - run: echo "test"
"""

        parsed, _ = yaml_parser.parse_string(workflow)
        findings = rule.evaluate("test.yml", parsed, workflow)

        assert len(findings) > 0
        assert any("AWS_SECRET_ACCESS_KEY" in f.description for f in findings)
