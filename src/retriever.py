
"""Role-aware document retrieval."""

import logging

from src.access_control import normalize_role
from src.config import settings
from src.diagnostics import (
    PipelineStageError,
    extract_safe_error_context,
    format_safe_error_fields,
)


logger = logging.getLogger(__name__)


def retrieve_documents(vector_store, question: str, user_role: str):
    """Retrieve documents using the authenticated user's role."""

    role = normalize_role(user_role)

    if role is None:
        raise PermissionError("Invalid user role.")

    if not isinstance(question, str) or not question.strip():
        raise ValueError("Question cannot be empty.")

    try:
        results = vector_store.similarity_search(
            query=question.strip(),
            user_role=role,
            k=settings.RETRIEVER_K,
        )

        if not isinstance(results, list):
            raise RuntimeError("Unexpected retrieval response.")

        return results

    except (PermissionError, ValueError):
        raise

    except Exception as error:
        ctx = extract_safe_error_context(error, default_stage="retrieval")
        logger.error(
            "Document retrieval failed (%s)",
            format_safe_error_fields(error, default_stage="retrieval"),
        )
        raise PipelineStageError(
            "Document retrieval is temporarily unavailable.",
            stage=str(ctx["stage"]),
        ) from error
