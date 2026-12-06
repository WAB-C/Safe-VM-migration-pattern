from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, field_validator


def normalize_token(value: str) -> str:
    return value.strip().lower().replace(" ", "_")


class CanonicalModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        populate_by_name=True,
        str_strip_whitespace=True,
        validate_assignment=True,
    )

    @field_validator("*", mode="before")
    @classmethod
    def reject_blank_strings(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            raise ValueError("must not be blank")
        return value
