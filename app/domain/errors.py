from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class DomainError(RuntimeError):
    code: str
    message: str
    component: str = "application"
    status_code: int = 400
    retryable: bool = False
    context: dict[str, Any] = field(default_factory=dict)

    def __str__(self) -> str:
        return self.message


class ServiceError(DomainError):
    """Public failure details are independent of the calling transport."""

    def __init__(self, status_code: int, detail: Any, *, headers: dict[str, str] | None = None) -> None:
        fields = detail if isinstance(detail, dict) else {}
        super().__init__(
            code=fields.get("code", f"HTTP_{status_code}"),
            message=str(fields.get("message", detail)),
            component=fields.get("component", "application"),
            status_code=status_code,
            retryable=fields.get("retryable", status_code in {429, 502, 503, 504}),
            context=fields.get("context", {}),
        )
        self.detail = detail
        self.headers = headers


class QueueFull(ServiceError):
    def __init__(self) -> None:
        super().__init__(429, "Очередь заполнена. Повторите запрос позже.", headers={"Retry-After": "5"})


class NotFound(ServiceError):
    def __init__(self, detail: Any) -> None:
        super().__init__(404, detail)


class Conflict(ServiceError):
    def __init__(self, detail: Any) -> None:
        super().__init__(409, detail)


class InvalidInput(ServiceError):
    def __init__(self, detail: Any) -> None:
        super().__init__(422, detail)


class IntegrationUnavailable(ServiceError):
    def __init__(self, detail: Any) -> None:
        super().__init__(503, detail)
