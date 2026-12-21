"""Consistent result metadata returned by MCP tools."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Self
from uuid import uuid4

from pydantic import ConfigDict, Field, model_validator

from action1_mcp.mcp_models.bounded import BoundedModel, Text


class Completeness(StrEnum):
    """Coverage of requested data."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class ToolResult[T](BoundedModel):
    """Wrap tool data with its scope, retrieval time, and collection status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    data: T = Field(description="Read evidence.")
    org_ids: tuple[Text, ...] = Field(
        default=(),
        description="Organizations represented.",
    )
    retrieved_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC assembly time, not source freshness.",
    )
    completeness: Completeness = Field(
        default=Completeness.COMPLETE,
        description="Collection coverage.",
    )
    warnings: tuple[Text, ...] = Field(
        default=(),
        description="Interpretation limits.",
    )
    next_cursor: Text | None = Field(
        default=None,
        description="Continuation token or null.",
    )
    total_items: int | None = Field(
        default=None,
        ge=0,
        description="Exact primary population; null if unknown.",
    )
    result_id: Text = Field(default_factory=lambda: str(uuid4()), description="Unique result ID.")

    @staticmethod
    def build[U](
        *,
        data: U,
        org_ids: tuple[str, ...] = (),
        warnings: tuple[str, ...] = (),
        next_cursor: str | None = None,
        continuation_warning: str = "collection is partial; continue with next_cursor",
        total_items: int | None = None,
        partial: bool = False,
        unknown: bool = False,
    ) -> ToolResult[U]:
        """Derive collection state and continuation guidance from collected evidence."""
        if next_cursor is not None:
            warnings = (*warnings, continuation_warning)
        return ToolResult[U](
            data=data,
            org_ids=org_ids,
            completeness=(
                Completeness.PARTIAL
                if partial or next_cursor is not None
                else Completeness.UNKNOWN
                if unknown
                else Completeness.COMPLETE
            ),
            warnings=warnings,
            next_cursor=next_cursor,
            total_items=total_items,
        )

    @model_validator(mode="after")
    def consistent_collection(self) -> Self:
        if self.next_cursor is not None and self.completeness != Completeness.PARTIAL:
            raise ValueError("continuation requires partial completeness")
        return self
