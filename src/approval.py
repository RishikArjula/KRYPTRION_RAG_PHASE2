
"""Restricted document approval database operations."""

import json
import logging
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import UUID

import psycopg

from src.config import settings


logger = logging.getLogger(__name__)


class ApprovalExecutionError(RuntimeError):
    """Raised when the approval database operation fails."""


def _validate_uuid(value: str, field_name: str) -> str:
    """Validate and normalize a UUID."""
    try:
        return str(UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        raise ValueError(f"Invalid {field_name}.") from None


def _parse_database_url(database_url: str) -> dict:
    """Parse a PostgreSQL URL into safe Psycopg connection parameters."""

    try:
        parsed = urlsplit(database_url)

        if parsed.scheme not in {"postgresql", "postgres"}:
            raise ValueError("Unsupported database URL scheme.")

        if not parsed.hostname or not parsed.username or parsed.password is None:
            raise ValueError("Incomplete database connection URL.")

        if not parsed.path or parsed.path == "/":
            raise ValueError("Database name is missing.")

        if parsed.fragment:
            raise ValueError("Database URL fragments are not supported.")

        query = parse_qs(parsed.query, strict_parsing=True)

        if set(query) - {"sslmode"}:
            raise ValueError("Unsupported database URL query parameter.")

        sslmode = query.get("sslmode", ["require"])

        if len(sslmode) != 1 or sslmode[0] != "require":
            raise ValueError("Approval database connections require SSL.")

        return {
            "host": parsed.hostname,
            "port": parsed.port or 5432,
            "dbname": unquote(parsed.path.lstrip("/")),
            "user": unquote(parsed.username),
            "password": unquote(parsed.password),
            "sslmode": "require",
            "connect_timeout": 10,
        }

    except (ValueError, TypeError) as error:
        raise ValueError("Invalid approval database connection URL.") from error


def approve_document(
    document_id: str,
    decision: str,
    approver_id: str,
    remarks: str | None = None,
) -> dict:
    """
    Execute the restricted PostgreSQL approval function.

    The caller must supply an approver ID obtained from a
    previously verified Supabase identity.
    """

    database_url = settings.SUPABASE_APPROVAL_DB_URL

    if not database_url:
        raise ApprovalExecutionError(
            "Approval database connection is not configured."
        )

    if decision not in {"approved", "rejected"}:
        raise ValueError("Invalid approval decision.")

    # Validate identifiers before opening a database connection.
    document_id = _validate_uuid(document_id, "document ID")
    approver_id = _validate_uuid(approver_id, "approver ID")

    try:
        connection_parameters = _parse_database_url(database_url)

        with psycopg.connect(**connection_parameters) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT rag.approve_document(
                        %s::uuid,
                        %s::text,
                        %s::uuid,
                        %s::text
                    );
                    """,
                    (
                        document_id,
                        decision,
                        approver_id,
                        remarks,
                    ),
                )

                result = cursor.fetchone()

                if result is None:
                    raise ApprovalExecutionError(
                        "Approval function returned no result."
                    )

                response = result[0]

                if isinstance(response, str):
                    response = json.loads(response)

                if not isinstance(response, dict):
                    raise ApprovalExecutionError(
                        "Unexpected approval response."
                    )

                return response

    except ApprovalExecutionError:
        raise

    except Exception as error:
        logger.error(
            "Approval database operation failed: %s",
            type(error).__name__,
        )

        raise ApprovalExecutionError(
            "The document approval operation could not be completed."
        ) from error
