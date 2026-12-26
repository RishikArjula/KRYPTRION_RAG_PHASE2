
"""Super Admin document lifecycle operations for KRYPTRION."""

import json
import logging
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb

from src.config import settings


logger = logging.getLogger(__name__)


class DocumentLifecycleError(RuntimeError):
    """Raised when a document lifecycle operation fails."""


class LifecycleNotFoundError(DocumentLifecycleError):
    """Raised when a target document or release cannot be found."""


class LifecycleStateError(DocumentLifecycleError):
    """Raised when a lifecycle transition violates business state rules."""


def _validate_uuid(value: str, field_name: str) -> str:
    """Validate and normalize a UUID."""
    try:
        return str(UUID(str(value)))
    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError(f"Invalid {field_name}.") from error


def _database_connection_parameters() -> dict:
    """Parse the dedicated approval database URL safely."""
    database_url = settings.SUPABASE_APPROVAL_DB_URL

    if not database_url:
        raise DocumentLifecycleError(
            "The document lifecycle service is not configured."
        )

    try:
        parsed = urlsplit(database_url)

        if parsed.scheme not in ("postgres", "postgresql"):
            raise ValueError("Unsupported database URL scheme.")

        if not parsed.hostname or not parsed.username:
            raise ValueError("Database host or username is missing.")

        if parsed.password is None:
            raise ValueError("Database password is missing.")

        database_name = unquote(parsed.path.lstrip("/"))
        if not database_name:
            raise ValueError("Database name is missing.")

        if parsed.fragment:
            raise ValueError("Database URL fragments are not allowed.")

        query = parse_qs(parsed.query, keep_blank_values=True)

        # Only the required SSL mode is accepted.
        if set(query) - {"sslmode"}:
            raise ValueError("Unsupported database URL parameter.")

        ssl_modes = query.get("sslmode", [])
        if ssl_modes != ["require"]:
            raise ValueError("Database SSL mode must be require.")

        port = parsed.port or 5432

        return {
            "host": parsed.hostname,
            "port": port,
            "dbname": database_name,
            "user": unquote(parsed.username),
            "password": unquote(parsed.password),
            "sslmode": "require",
            "connect_timeout": 10,
        }

    except (ValueError, TypeError, AttributeError) as error:
        logger.error(
            "Lifecycle database configuration validation failed: %s",
            type(error).__name__,
        )
        raise DocumentLifecycleError(
            "The document lifecycle database configuration is invalid."
        ) from error


def _decode_json_result(value):
    """Normalize JSONB results returned by psycopg."""
    if isinstance(value, (dict, list)):
        return value

    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError as error:
            raise DocumentLifecycleError(
                "The lifecycle database returned an invalid response."
            ) from error

    raise DocumentLifecycleError(
        "The lifecycle database returned an unexpected response."
    )


def _call_lifecycle_function(
    function_sql: str,
    parameters: tuple = (),
):
    """Execute one approved lifecycle RPC using the dedicated DB identity."""
    connection_parameters = _database_connection_parameters()

    try:
        with psycopg.connect(**connection_parameters) as connection:
            with connection.cursor() as cursor:
                cursor.execute(function_sql, parameters)
                row = cursor.fetchone()

                if row is None:
                    raise DocumentLifecycleError(
                        "The lifecycle database returned no result."
                    )

                return _decode_json_result(row[0])

    except DocumentLifecycleError:
        raise
    except psycopg.Error as error:
        sqlstate = getattr(error, "sqlstate", None)
        message_lower = str(error).lower()
        if sqlstate == "P0002" or "not found" in message_lower:
            raise LifecycleNotFoundError(
                "The requested document or release was not found."
            ) from error
        if sqlstate == "22023" or (
            sqlstate == "P0001"
            and any(
                phrase in message_lower
                for phrase in (
                    "only ",
                    "five-group release",
                    "not pending",
                    "no retained chunks",
                    "no staging chunks",
                    "remarks exceed",
                    "invalid ",
                    "mismatch",
                )
            )
        ):
            raise LifecycleStateError(
                "The requested document lifecycle transition is not valid for the current state."
            ) from error
        logger.error(
            "Lifecycle database operation failed: %s",
            type(error).__name__,
        )
        raise DocumentLifecycleError(
            "The document lifecycle operation could not be completed."
        ) from error
    except Exception as error:
        logger.error(
            "Unexpected lifecycle operation failure: %s",
            type(error).__name__,
        )
        raise DocumentLifecycleError(
            "An unexpected document lifecycle error occurred."
        ) from error


def list_documents() -> list:
    """Return the document registry for the Super Admin."""
    result = _call_lifecycle_function(
        "SELECT rag.admin_list_documents()"
    )

    if not isinstance(result, list):
        raise DocumentLifecycleError(
            "The document registry response is invalid."
        )

    return result


def get_document_versions(document_id: str) -> list:
    """Return all retained versions of a document source."""
    normalized_id = _validate_uuid(document_id, "document ID")

    result = _call_lifecycle_function(
        "SELECT rag.admin_document_versions(%s::uuid)",
        (normalized_id,),
    )

    if not isinstance(result, list):
        raise DocumentLifecycleError(
            "The document version response is invalid."
        )

    return result


def get_document_audit(limit: int = 100) -> list:
    """Return recent document lifecycle audit events."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("Audit limit must be an integer.")

    if limit < 1 or limit > 500:
        raise ValueError("Audit limit must be between 1 and 500.")

    result = _call_lifecycle_function(
        "SELECT rag.admin_document_audit(%s::integer)",
        (limit,),
    )

    if not isinstance(result, list):
        raise DocumentLifecycleError(
            "The document audit response is invalid."
        )

    return result


def deactivate_document(
    document_id: str,
    actor_id: str,
) -> dict:
    """Deactivate the currently approved document version."""
    normalized_document_id = _validate_uuid(
        document_id,
        "document ID",
    )
    normalized_actor_id = _validate_uuid(
        actor_id,
        "actor ID",
    )

    result = _call_lifecycle_function(
        """
        SELECT rag.deactivate_document(
            %s::uuid,
            %s::uuid
        )
        """,
        (normalized_document_id, normalized_actor_id),
    )

    if not isinstance(result, dict):
        raise DocumentLifecycleError(
            "The deactivation response is invalid."
        )

    return result


def restore_document(
    document_id: str,
    actor_id: str,
) -> dict:
    """Restore a previously retired or deactivated document version."""
    normalized_document_id = _validate_uuid(
        document_id,
        "document ID",
    )
    normalized_actor_id = _validate_uuid(
        actor_id,
        "actor ID",
    )

    result = _call_lifecycle_function(
        """
        SELECT rag.restore_document(
            %s::uuid,
            %s::uuid
        )
        """,
        (normalized_document_id, normalized_actor_id),
    )

    if not isinstance(result, dict):
        raise DocumentLifecycleError(
            "The restoration response is invalid."
        )

    return result


def _validate_remarks(remarks: str | None) -> str | None:
    """Validate optional Super Admin lifecycle remarks."""
    if remarks is None:
        return None
    if not isinstance(remarks, str):
        raise ValueError("Remarks must be a string.")
    cleaned = remarks.strip()
    if not cleaned:
        return None
    if len(cleaned) > 500:
        raise ValueError("Remarks must be 500 characters or fewer.")
    return cleaned


def _call_lifecycle_dict_rpc(
    function_sql: str,
    parameters: tuple,
    *,
    invalid_message: str,
) -> dict:
    """Execute a lifecycle RPC expected to return a JSON object."""
    result = _call_lifecycle_function(function_sql, parameters)
    if not isinstance(result, dict):
        raise DocumentLifecycleError(invalid_message)
    return result


def validate_staged_document(
    document_id: str,
    actor_id: str,
    validation_report: dict | None = None,
) -> dict:
    """Validate a staged Draft document so it transitions to Validated."""
    normalized_document_id = _validate_uuid(document_id, "document ID")
    normalized_actor_id = _validate_uuid(actor_id, "actor ID")
    report_payload = validation_report or {}
    if validation_report is not None and not isinstance(validation_report, dict):
        raise ValueError("Validation report must be a JSON object.")

    try:
        serialized_report = json.dumps(report_payload, allow_nan=False)
    except (TypeError, ValueError) as error:
        raise ValueError(
            "Validation report must contain only finite JSON-serializable values."
        ) from error

    if len(serialized_report.encode("utf-8")) > 65536:
        raise ValueError("Validation report exceeds maximum size of 64 KiB.")

    return _call_lifecycle_dict_rpc(
        """
        SELECT rag.validate_document(
            %s::uuid,
            %s::uuid,
            %s::jsonb
        )
        """,
        (
            normalized_document_id,
            normalized_actor_id,
            Jsonb(report_payload),
        ),
        invalid_message="The document validation response is invalid.",
    )


def publish_document(
    document_id: str,
    actor_id: str,
    remarks: str | None = None,
) -> dict:
    """Publish a Validated single document directly as Super Admin."""
    normalized_document_id = _validate_uuid(document_id, "document ID")
    normalized_actor_id = _validate_uuid(actor_id, "actor ID")
    cleaned_remarks = _validate_remarks(remarks)

    return _call_lifecycle_dict_rpc(
        """
        SELECT rag.publish_document(
            %s::uuid,
            %s::uuid,
            %s::text
        )
        """,
        (normalized_document_id, normalized_actor_id, cleaned_remarks),
        invalid_message="The document publish response is invalid.",
    )


def validate_release(
    release_id: str,
    actor_id: str,
) -> dict:
    """Validate all canonical group documents in a Draft release atomically."""
    normalized_release_id = _validate_uuid(release_id, "release ID")
    normalized_actor_id = _validate_uuid(actor_id, "actor ID")

    return _call_lifecycle_dict_rpc(
        """
        SELECT rag.validate_release(
            %s::uuid,
            %s::uuid
        )
        """,
        (normalized_release_id, normalized_actor_id),
        invalid_message="The release validation response is invalid.",
    )


def publish_release(
    release_id: str,
    actor_id: str,
    remarks: str | None = None,
) -> dict:
    """Atomically publish all 5 canonical groups of a Validated release."""
    normalized_release_id = _validate_uuid(release_id, "release ID")
    normalized_actor_id = _validate_uuid(actor_id, "actor ID")
    cleaned_remarks = _validate_remarks(remarks)

    return _call_lifecycle_dict_rpc(
        """
        SELECT rag.publish_release(
            %s::uuid,
            %s::uuid,
            %s::text
        )
        """,
        (normalized_release_id, normalized_actor_id, cleaned_remarks),
        invalid_message="The release publish response is invalid.",
    )


def list_releases() -> list[dict]:
    """List atomic releases for the Super Admin dashboard."""
    result = _call_lifecycle_function("SELECT rag.admin_list_releases()")
    if not isinstance(result, list):
        raise DocumentLifecycleError("The release listing response is invalid.")
    return result


def get_release(release_id: str) -> dict:
    """Inspect a single release and all linked document items."""
    normalized_release_id = _validate_uuid(release_id, "release ID")

    return _call_lifecycle_dict_rpc(
        """
        SELECT rag.admin_get_release(%s::uuid)
        """,
        (normalized_release_id,),
        invalid_message="The release detail response is invalid.",
    )


_VALID_DOCUMENT_STATUSES = frozenset(
    {
        "pending",
        "draft",
        "validated",
        "published",
        "approved",
        "rejected",
        "superseded",
        "retired",
        "archived",
        "deactivated",
    }
)

_VALID_GROUP_KEYS = frozenset(
    {
        "shared",
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    }
)

_VALID_AUDIT_ACTIONS = frozenset(
    {
        "submitted",
        "drafted",
        "validated",
        "validation_failed",
        "published",
        "approved",
        "rejected",
        "superseded",
        "deactivated",
        "archived",
        "restored",
        "release_created",
        "release_validated",
        "release_published",
        "release_failed",
    }
)


def list_documents_paginated(
    *,
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
    group_key: str | None = None,
) -> dict:
    """Return paginated document registry metadata, active state, and chunk counts."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200:
        raise ValueError("Document listing limit must be between 1 and 200.")

    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("Document listing offset must be a non-negative integer.")

    normalized_status: str | None = None
    if status is not None:
        normalized_status = str(status).strip()
        if normalized_status not in _VALID_DOCUMENT_STATUSES:
            raise ValueError("Invalid document status filter.")

    normalized_group: str | None = None
    if group_key is not None:
        normalized_group = str(group_key).strip()
        if normalized_group not in _VALID_GROUP_KEYS:
            raise ValueError("Invalid document group_key filter.")

    return _call_lifecycle_dict_rpc(
        """
        SELECT rag.admin_list_documents_paginated(
            %s::integer,
            %s::integer,
            %s::text,
            %s::text
        )
        """,
        (limit, offset, normalized_status, normalized_group),
        invalid_message="The paginated document listing response is invalid.",
    )


def get_document_audit_paginated(
    *,
    limit: int = 100,
    offset: int = 0,
    action: str | None = None,
    document_id: str | None = None,
) -> dict:
    """Return paginated lifecycle audit events enriched with source filenames."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 500:
        raise ValueError("Audit limit must be between 1 and 500.")

    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("Audit offset must be a non-negative integer.")

    normalized_action: str | None = None
    if action is not None:
        normalized_action = str(action).strip()
        if normalized_action not in _VALID_AUDIT_ACTIONS:
            raise ValueError("Invalid audit action filter.")

    normalized_doc_id = (
        _validate_uuid(document_id, "document ID")
        if document_id is not None
        else None
    )

    return _call_lifecycle_dict_rpc(
        """
        SELECT rag.admin_document_audit_paginated(
            %s::integer,
            %s::integer,
            %s::text,
            %s::uuid
        )
        """,
        (limit, offset, normalized_action, normalized_doc_id),
        invalid_message="The paginated document audit response is invalid.",
    )


def get_kb_summary() -> dict:
    """Return aggregate knowledge-base document counts and failure metrics."""
    return _call_lifecycle_dict_rpc(
        "SELECT rag.admin_kb_summary()",
        (),
        invalid_message="The knowledge-base summary response is invalid.",
    )


def get_kb_detailed_health(
    *,
    expected_model: str,
    expected_dimensions: int = 384,
) -> dict:
    """Return bounded knowledge-base content health and table availability diagnostics."""
    if not isinstance(expected_model, str) or not expected_model.strip():
        raise ValueError("Expected embedding model is required.")

    if (
        isinstance(expected_dimensions, bool)
        or not isinstance(expected_dimensions, int)
        or expected_dimensions <= 0
    ):
        raise ValueError("Expected embedding dimensions must be a positive integer.")

    return _call_lifecycle_dict_rpc(
        """
        SELECT rag.admin_kb_detailed_health(
            %s::text,
            %s::integer
        )
        """,
        (expected_model.strip(), expected_dimensions),
        invalid_message="The knowledge-base health response is invalid.",
    )
