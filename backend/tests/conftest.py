"""Pytest configuration and fixtures."""

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.database import Base


@pytest.fixture
def db_session():
    """Create a test database session."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)
    session = SessionLocal()
    yield session
    session.close()


@pytest.fixture
def sample_workflow_yaml():
    """Sample workflow YAML for testing."""
    return """
name: Test Workflow
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: echo "test"
"""


@pytest.fixture
def vulnerable_workflow_yaml():
    """Vulnerable workflow YAML for testing."""
    return """
name: Vulnerable Workflow
on: [pull_request_target]
jobs:
  test:
    runs-on: self-hosted
    permissions: write-all
    steps:
      - uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo ${{ github.event.issue.title }}
"""
