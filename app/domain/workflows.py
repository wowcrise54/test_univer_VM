"""State transitions shared by durable local jobs and remote orchestration."""
from dataclasses import dataclass
from enum import StrEnum

ACTIVE = frozenset({"queued", "running", "cancelling"})
TERMINAL = frozenset({"completed", "completed_with_errors", "failed", "cancelled"})
OPERATION_TERMINAL = TERMINAL | {"interrupted", "needs_attention"}


class Resume(StrEnum):
    IGNORE = "ignore"
    CANCEL = "cancel"
    REVIEW = "review"
    MONITOR = "monitor"
    RUN = "run"


def recovery(
    status: str, *, cancelled: bool, checkpoint: bool = False, uncertain: bool = False,
) -> Resume:
    if status not in ACTIVE:
        return Resume.IGNORE
    if cancelled or status == "cancelling":
        return Resume.CANCEL
    if checkpoint:
        return Resume.MONITOR
    if uncertain:
        return Resume.REVIEW
    return Resume.RUN


def predecessors(target: str | None) -> list[str]:
    """The database checks the old state in the same statement as the write."""
    if target is None or target in {"cancelled", "cancelling"}:
        return sorted(ACTIVE)
    if target == "queued":
        return ["queued"]
    if target == "running" or target in TERMINAL:
        return ["queued", "running"]
    raise ValueError(f"Unknown workflow status: {target}")


@dataclass(frozen=True, slots=True)
class Settlement:
    state: str
    delay: int = 0
    restore_attempt: bool = False


def settle_attempt(
    attempt: int, maximum: int, *, error: str | None, interrupted: bool, retryable: bool = True,
) -> Settlement:
    if interrupted:
        return Settlement("queued", restore_attempt=True)
    if not error:
        return Settlement("done")
    if attempt >= maximum or not retryable:
        return Settlement("failed")
    return Settlement("queued", delay=2 ** min(8, max(0, attempt)))
