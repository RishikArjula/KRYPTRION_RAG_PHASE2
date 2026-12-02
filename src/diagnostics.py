"""Sanitized structured diagnostic helpers for RAG pipeline error reporting."""

from __future__ import annotations

import re

_SQLSTATE_PATTERN = re.compile(r"^[0-9A-Z]{5}$")


class PipelineStageError(RuntimeError):
    """RuntimeError tagged with a sanitized pipeline execution stage."""

    def __init__(self, message: str, *, stage: str) -> None:
        super().__init__(message)
        self.stage = stage


def _extract_int_attr(err: BaseException, names: tuple[str, ...]) -> int | None:
    for attr in names:
        val = getattr(err, attr, None)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    return None


def _extract_sqlstate(err: BaseException) -> str | None:
    for attr in ("sqlstate", "pgcode"):
        val = getattr(err, attr, None)
        if isinstance(val, str) and _SQLSTATE_PATTERN.fullmatch(val):
            return val
    return None


def extract_safe_error_context(
    error: BaseException,
    default_stage: str = "rag_pipeline",
) -> dict[str, str | int | None]:
    """Walk exception chain safely and extract stage, root class, HTTP code, and SQLSTATE."""
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        chain.append(current)
        current = current.__cause__ if current.__cause__ is not None else current.__context__

    # Walk from deepest root exception back to outermost so the most specific
    # underlying stage, root class, HTTP status code, and SQLSTATE win.
    stage = default_stage
    root_error = type(chain[-1]).__name__
    status_code: int | None = None
    sqlstate: str | None = None

    for exc in reversed(chain):
        exc_stage = getattr(exc, "stage", None)
        if isinstance(exc_stage, str) and exc_stage:
            stage = exc_stage
            break

    for exc in reversed(chain):
        if status_code is None:
            status_code = _extract_int_attr(exc, ("status_code", "code"))
        if sqlstate is None:
            sqlstate = _extract_sqlstate(exc)

    return {
        "stage": stage,
        "root_error": root_error,
        "status_code": status_code,
        "sqlstate": sqlstate,
    }


def format_safe_error_fields(
    error: BaseException,
    default_stage: str = "rag_pipeline",
) -> str:
    """Format sanitized key=value diagnostic fields without any secrets or raw messages."""
    ctx = extract_safe_error_context(error, default_stage=default_stage)
    parts = [
        f"stage={ctx['stage']}",
        f"root_error={ctx['root_error']}",
    ]
    if ctx["status_code"] is not None:
        parts.append(f"status_code={ctx['status_code']}")
    if ctx["sqlstate"] is not None:
        parts.append(f"sqlstate={ctx['sqlstate']}")
    return " ".join(parts)


def format_safe_llm_event(
    *,
    provider: str,
    model: str,
    mode: str,
    status: str,
    error: BaseException | None = None,
    default_stage: str = "llm_invoke",
) -> str:
    """Format sanitized LLM execution metadata without secrets, prompts, or content."""
    parts = [
        f"provider={provider}",
        f"model={model}",
        f"mode={mode}",
        f"status={status}",
    ]
    if error is not None:
        parts.append(format_safe_error_fields(error, default_stage=default_stage))
    return " ".join(parts)
