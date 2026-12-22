"""Shared pydantic base for the SDK's models.

Two rules hold for every model built on it:

* A validation failure is raised as one of the SDK's typed errors, never as
  ``pydantic.ValidationError``.
* Error messages name the field and the rule that failed and never contain the
  input value, because inputs here are tokens, claims and secrets.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from pydantic import BaseModel, ConfigDict
from pydantic import ValidationError as PydanticValidationError
from typing_extensions import Self

from .errors import AAIError, ConfigurationError

#: Alias, because a model with a field called ``type`` cannot spell ``type[...]`` itself.
ErrorType = type[AAIError]


def describe(label: str, error: PydanticValidationError) -> str:
    problems = []
    for item in error.errors(include_input=False, include_url=False, include_context=False):
        where = ".".join(str(part) for part in item["loc"])
        message = item["msg"].removeprefix("Value error, ")
        problems.append(f"{where}: {message}" if where else message)
    return f"{label}: " + "; ".join(problems)


class Model(BaseModel):
    """Frozen, and failing with ``error_type`` instead of pydantic's own error."""

    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    #: The SDK error raised when validation fails.
    error_type: ClassVar[ErrorType] = ConfigurationError
    #: How the model is named in error messages.
    label: ClassVar[str] = "configuration"

    # Hidden from type checkers so they keep the field-typed constructor signature.
    if not TYPE_CHECKING:

        def __init__(self, **data: Any) -> None:
            try:
                super().__init__(**data)
            except PydanticValidationError as error:
                raise self.error_type(describe(self.label, error)) from None

    @classmethod
    def parse(cls, data: Any) -> Self:
        """Validate ``data`` (a mapping, e.g. decoded JSON or YAML) into this model."""
        try:
            return cls.model_validate(data)
        except PydanticValidationError as error:
            raise cls.error_type(describe(cls.label, error)) from None


class WireModel(Model):
    """For data received from a provider: no type coercion, unknown fields ignored."""

    model_config = ConfigDict(strict=True, extra="ignore")


class ConfigModel(Model):
    """For operator configuration: lists become tuples/sets, unknown fields are an error."""

    model_config = ConfigDict(extra="forbid")
