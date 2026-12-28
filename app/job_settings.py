from dataclasses import dataclass
from os import getenv


@dataclass(frozen=True)
class JobTiming:
    heartbeat: int = 10
    warning: int = 30
    recovery: int = 60

    def __post_init__(self) -> None:
        if not (0 < self.heartbeat < self.warning and self.warning + self.heartbeat <= self.recovery):
            raise ValueError("Require 0 < heartbeat < warning and warning + heartbeat <= recovery")

    @property
    def lease(self) -> int:
        return self.recovery - self.heartbeat


TIMING = JobTiming(
    int(getenv("MPVM_RUNTIME_HEARTBEAT_SECONDS", "10")),
    int(getenv("MPVM_RUNTIME_WARNING_SECONDS", "30")),
    int(getenv("MPVM_RUNTIME_RECOVERY_SECONDS", "60")),
)
