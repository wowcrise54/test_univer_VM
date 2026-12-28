"""Domain-oriented persistence interfaces backed by the legacy DB facade."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .bundle import RepositoryBundle

__all__ = ["RepositoryBundle"]


def __getattr__(name: str) -> type[RepositoryBundle]:
    # Importing a single repository for a health probe must not load the entire bundle.
    if name == "RepositoryBundle":
        from .bundle import RepositoryBundle

        return RepositoryBundle
    raise AttributeError(name)
