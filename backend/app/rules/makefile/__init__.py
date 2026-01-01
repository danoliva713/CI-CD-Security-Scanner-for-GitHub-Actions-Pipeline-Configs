"""Makefile security rules."""

from app.rules.makefile.risky_commands import RiskyCommandsRule

__all__ = ["RiskyCommandsRule"]
