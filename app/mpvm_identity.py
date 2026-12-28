"""Execution identity follows request/task contexts, never global mutable login state."""
from contextvars import ContextVar
from dataclasses import dataclass


@dataclass
class Principal:
    user_id: int
    binding: str | None = None


current: ContextVar[Principal | None] = ContextVar("mpvm_principal", default=None)


def binding() -> str:
    principal = current.get()
    if principal is None:
        return "service"
    return principal.binding or f"unconnected:{principal.user_id}"
