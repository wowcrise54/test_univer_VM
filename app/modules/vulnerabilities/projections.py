"""Bound recovery of derived data while preserving an operator's cancellation."""
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Publication:
    state: str
    cooled: bool
    payload_version: int


@dataclass(frozen=True, slots=True)
class ProjectionRecovery:
    repairs: int = 2
    cooldown_minutes: int = 15

    def next_key(self, source: str, lookup: Callable[[str], Publication | None]) -> str | None:
        for generation in range(self.repairs + 1):
            candidate = source if not generation else f"{source}:repair:{generation}"
            prior = lookup(candidate)
            if prior is None:
                return candidate
            if prior.state != "failed" or not prior.cooled or prior.payload_version != 1:
                break
        return None


DEFAULT_RECOVERY = ProjectionRecovery()
