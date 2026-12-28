from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

Severity = Literal["critical", "high", "medium", "low", "unknown"]
Detail = Literal["brief", "full"]
Source = Literal["os", "software", "docker", "wazuh", "circl"]
Limit = Annotated[int, Field(ge=1, le=200, description="Maximum number of rows to return.")]
Offset = Annotated[int, Field(ge=0, description="Rows to skip, for paging.")]
