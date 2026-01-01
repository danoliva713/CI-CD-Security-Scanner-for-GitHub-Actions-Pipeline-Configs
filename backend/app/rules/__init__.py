"""Security rules engine."""

from typing import List
from app.rules.base import Rule, Finding
from app.rules.github_actions import (
    UnpinnedActionsRule,
    BroadPermissionsRule,
    DangerousPRTriggersRule,
    ScriptInjectionRule,
    SelfHostedRunnersRule,
    SecretExposureRule,
)
from app.rules.makefile import RiskyCommandsRule
from app.rules.pipeline_configs import (
    PipelineConfigRule,
)


def get_all_rules() -> List[Rule]:
    """Get all available security rules."""
    return [
        # GitHub Actions rules
        UnpinnedActionsRule(),
        BroadPermissionsRule(),
        DangerousPRTriggersRule(),
        ScriptInjectionRule(),
        SelfHostedRunnersRule(),
        SecretExposureRule(),
        # Makefile rules
        RiskyCommandsRule(),
        # Pipeline config rules
        PipelineConfigRule(),
    ]


__all__ = [
    "Rule",
    "Finding",
    "get_all_rules",
    "UnpinnedActionsRule",
    "BroadPermissionsRule",
    "DangerousPRTriggersRule",
    "ScriptInjectionRule",
    "SelfHostedRunnersRule",
    "SecretExposureRule",
    "RiskyCommandsRule",
    "PipelineConfigRule",
]
