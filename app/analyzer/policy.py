from __future__ import annotations

from app.models.result import Decision, RiskLevel


class PolicyEngine:
    def __init__(self, policy: dict[RiskLevel, Decision] | None = None) -> None:
        self.policy = policy or {
            RiskLevel.ACCEPTABLE: Decision.ALLOW,
            RiskLevel.SIGNIFICANT: Decision.ALLOW_WITH_WARNING,
            RiskLevel.CRITICAL: Decision.BLOCK,
        }

    def decide(self, risk: RiskLevel) -> Decision:
        return self.policy[risk]
