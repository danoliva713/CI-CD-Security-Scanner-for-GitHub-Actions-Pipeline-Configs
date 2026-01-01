"""GitHub Actions security rules."""

from app.rules.github_actions.unpinned_actions import UnpinnedActionsRule
from app.rules.github_actions.broad_permissions import BroadPermissionsRule
from app.rules.github_actions.dangerous_triggers import DangerousPRTriggersRule
from app.rules.github_actions.script_injection import ScriptInjectionRule
from app.rules.github_actions.selfhosted_runners import SelfHostedRunnersRule
from app.rules.github_actions.secret_exposure import SecretExposureRule

__all__ = [
    "UnpinnedActionsRule",
    "BroadPermissionsRule",
    "DangerousPRTriggersRule",
    "ScriptInjectionRule",
    "SelfHostedRunnersRule",
    "SecretExposureRule",
]
