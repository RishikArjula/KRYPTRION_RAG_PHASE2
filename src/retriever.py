
"""Role-aware document retrieval."""

import logging

from src.access_control import normalize_role
from src.config import settings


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
        logger.error(
            "Document retrieval failed: %s",
            type(error).__name__,
        )
        raise RuntimeError(
            "Document retrieval is temporarily unavailable."
        ) from error
