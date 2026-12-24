"""Translate failures only for legacy Python entry points with an HTTPException contract."""
from collections.abc import Callable
from functools import wraps

from fastapi import HTTPException

from .domain.errors import ServiceError


def legacy_http[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    @wraps(function)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return function(*args, **kwargs)
        except ServiceError as exc:
            raise HTTPException(exc.status_code, detail=exc.detail, headers=exc.headers) from exc

    return wrapped
