"""Progress for a single offset-based collection in an asset snapshot."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class CollectionPages:
    page_size: int
    maximum: int | None
    total: int | None = None
    offset: int = 0
    error: str | None = None
    done: bool = False
    _seen: set[bytes] = field(default_factory=set)

    @property
    def limit(self) -> int:
        size = self.page_size
        if self.maximum is not None:
            size = min(size, self.maximum - self.offset)
        if self.total is not None and self.total > self.offset:
            size = min(size, self.total - self.offset)
        return size

    def accept(self, batch: list[Any], total: int | None = None) -> bool:
        """Advance by actual rows, even when the server clamps the requested limit."""
        requested = self.limit
        if total is not None:
            if total < 0 or (self.total is not None and total != self.total):
                self.error = f"invalid or changed total ({self.total} -> {total})"
                return False
            self.total = total
        end = self.offset + len(batch)
        if len(batch) > requested or (self.total is not None and end > self.total):
            self.error = "more items than requested or reported"
            return False
        if not batch:
            self.done = True
            if self.total is not None and end != self.total:
                self.error = f"empty page after {end} of {self.total} items"
            return False
        self.done = end == self.total
        if self.offset or not self.done:
            key = hashlib.sha256(json.dumps(batch, sort_keys=True, ensure_ascii=False).encode()).digest()
            if key in self._seen:
                self.error = f"repeated page at offset {self.offset}"
                return False
            self._seen.add(key)
        self.offset = end
        if not self.done and end == self.maximum:
            self.error = f"configured limit reached after {end} items"
        return True
