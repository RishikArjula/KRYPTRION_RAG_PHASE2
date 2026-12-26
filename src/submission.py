
"""Controlled document submission to the dedicated KRYPTRION RAG schema."""

import hashlib
import math
import re
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb
from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter

from src.classification import validate_document_metadata
from src.config import settings
from src.embeddings import get_embedding_model


class DocumentSubmissionError(RuntimeError):
    """Raised when a document cannot be submitted."""


class DuplicateDocumentError(DocumentSubmissionError):
    """Raised when a duplicate PDF file hash or content hash is rejected."""


_SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")


def _parse_submission_database_url(database_url: str) -> dict:
    """Parse the restricted PostgreSQL URL safely."""

    try:
        parsed = urlsplit(database_url)

        if parsed.scheme not in {"postgres", "postgresql"}:
            raise ValueError("Unsupported database URL scheme.")

        if not all([
            parsed.hostname,
            parsed.username,
            parsed.password,
            parsed.path.strip("/"),
        ]):
            raise ValueError("Incomplete database URL.")

        if parsed.fragment:
            raise ValueError("URL fragments are not supported.")

        query = parse_qs(parsed.query, strict_parsing=True)

        if set(query) - {"sslmode"}:
            raise ValueError("Unsupported database URL parameters.")

        if query.get("sslmode", ["require"]) != ["require"]:
            raise ValueError("Database SSL is required.")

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
        raise ValueError(
            "The restricted ingestion database URL is invalid."
        ) from error


def _validate_submission_identity(uploader_id: str) -> str:
    """Validate and normalize the authenticated uploader UUID."""

    try:
        return str(UUID(str(uploader_id)))
    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError("Uploader identity is invalid.") from error


def _validate_classification(classification: dict) -> None:
    """Validate document classification before submission."""

    if not isinstance(classification, dict):
        raise ValueError("Document classification is invalid.")

    if not validate_document_metadata(classification):
        raise ValueError("Document classification is invalid.")

    source = classification.get("source")

    if (
        not isinstance(source, str)
        or not source.strip()
        or len(source) > 255
    ):
        raise ValueError("Document source is invalid.")


def _validate_chunks(
    chunks: list[dict],
    classification: dict | None = None,
) -> None:
    """
    Validate chunks against the database function contract.

    When classification is supplied, also verify that every chunk's
    metadata matches its parent document classification.
    """

    if not isinstance(chunks, list) or not 1 <= len(chunks) <= 2000:
        raise ValueError(
            "The document produced an invalid number of chunks."
        )

    if classification is not None:
        _validate_classification(classification)

    for chunk in chunks:
        if not isinstance(chunk, dict):
            raise ValueError("Invalid chunk structure.")

        content = chunk.get("content")
        page_number = chunk.get("page_number")
        chunk_index = chunk.get("chunk_index")
        embedding = chunk.get("embedding")
        metadata = chunk.get("metadata")

        if not isinstance(content, str) or not content.strip():
            raise ValueError("A chunk has invalid content.")

        if len(content) > 20000:
            raise ValueError("A chunk exceeds the allowed content size.")

        if (
            isinstance(page_number, bool)
            or not isinstance(page_number, int)
            or page_number < 1
        ):
            raise ValueError("A chunk has an invalid page number.")

        if (
            isinstance(chunk_index, bool)
            or not isinstance(chunk_index, int)
            or chunk_index < 0
        ):
            raise ValueError("A chunk has an invalid chunk index.")

        if not isinstance(embedding, list):
            raise ValueError("A chunk embedding is invalid.")

        if len(embedding) != settings.EMBEDDING_DIMENSIONS:
            raise ValueError("An embedding has an invalid dimension.")

        try:
            numeric_embedding = [
                float(value) for value in embedding
            ]
        except (TypeError, ValueError, OverflowError) as error:
            raise ValueError(
                "An embedding contains an invalid numeric value."
            ) from error

        if not all(
            math.isfinite(value) for value in numeric_embedding
        ):
            raise ValueError(
                "An embedding contains an invalid numeric value."
            )

        if chunk.get("embedding_model") != settings.EMBEDDING_MODEL:
            raise ValueError("An embedding uses an unexpected model.")

        if not isinstance(metadata, dict):
            raise ValueError("Chunk metadata is invalid.")

        content_hash = chunk.get("content_hash")

        if (
            not isinstance(content_hash, str)
            or not _SHA256_PATTERN.fullmatch(content_hash)
        ):
            raise ValueError("Chunk content hash is invalid.")

        expected_hash = hashlib.sha256(
            content.encode("utf-8")
        ).hexdigest()

        if content_hash != expected_hash:
            raise ValueError(
                "Chunk content hash does not match its content."
            )

        # Validate nested metadata against the parent classification.
        if classification is not None:
            required_fields = (
                "source",
                "document_type",
                "access_scope",
                "allowed_roles",
                "classification_status",
            )

            for field in required_fields:
                if metadata.get(field) != classification.get(field):
                    raise ValueError(
                        f"Chunk metadata does not match classification: {field}."
                    )

            if classification.get("access_scope") == "role":
                if metadata.get("section") != classification.get("section"):
                    raise ValueError(
                        "Chunk role section does not match classification."
                    )

            if (
                classification.get("access_scope") == "shared"
                and "section" in metadata
            ):
                raise ValueError(
                    "Shared knowledge cannot contain a role section."
                )

        # Validate metadata that describes the chunk itself.
        if (
            isinstance(metadata.get("page_number"), bool)
            or metadata.get("page_number") != page_number
        ):
            raise ValueError(
                "Chunk metadata page number does not match."
            )

        if (
            isinstance(metadata.get("chunk_index"), bool)
            or metadata.get("chunk_index") != chunk_index
        ):
            raise ValueError(
                "Chunk metadata index does not match."
            )

        if metadata.get("content_hash") != content_hash:
            raise ValueError(
                "Chunk metadata content hash does not match."
            )

        if metadata.get("embedding_model") != settings.EMBEDDING_MODEL:
            raise ValueError(
                "Chunk metadata contains an unexpected embedding model."
            )

        if (
            isinstance(metadata.get("embedding_dimensions"), bool)
            or metadata.get("embedding_dimensions")
            != settings.EMBEDDING_DIMENSIONS
        ):
            raise ValueError(
                "Chunk metadata contains an unexpected embedding dimension."
            )


def _prepare_preprocessed_chunks(
    documents: list[Document],
    classification: dict,
) -> list[dict]:
    """Generate embeddings while preserving original page boundaries."""

    if not isinstance(documents, list) or not documents:
        raise ValueError("No preprocessed documents were provided.")

    if len(documents) > 2000:
        raise ValueError("Too many chunks in one submission.")

    _validate_classification(classification)

    for document in documents:
        if not isinstance(document, Document):
            raise ValueError("A preprocessed document is invalid.")

        if (
            not isinstance(document.page_content, str)
            or not document.page_content.strip()
        ):
            raise ValueError("A preprocessed chunk has invalid content.")

        if len(document.page_content) > 20000:
            raise ValueError(
                "A preprocessed chunk exceeds the allowed size."
            )

        if not isinstance(document.metadata, dict):
            raise ValueError(
                "Preprocessed chunk metadata is invalid."
            )

    embedding_model = get_embedding_model()

    vectors = embedding_model.embed_documents(
        [document.page_content for document in documents]
    )

    if not isinstance(vectors, list) or len(vectors) != len(documents):
        raise ValueError("Embedding count does not match chunk count.")

    chunks = []

    for document, vector in zip(documents, vectors):
        original_metadata = document.metadata

        page_number = original_metadata.get("page_number")
        chunk_index = original_metadata.get("chunk_index")

        if (
            isinstance(page_number, bool)
            or not isinstance(page_number, int)
            or page_number < 1
        ):
            raise ValueError(
                "A preprocessed chunk has an invalid page number."
            )

        if (
            isinstance(chunk_index, bool)
            or not isinstance(chunk_index, int)
            or chunk_index < 0
        ):
            raise ValueError(
                "A preprocessed chunk has an invalid index."
            )

        if not isinstance(vector, (list, tuple)):
            raise ValueError("An embedding has an invalid format.")

        if len(vector) != settings.EMBEDDING_DIMENSIONS:
            raise ValueError("An embedding has an invalid dimension.")

        try:
            numeric_vector = [
                float(value) for value in vector
            ]
        except (TypeError, ValueError, OverflowError) as error:
            raise ValueError(
                "An embedding contains an invalid value."
            ) from error

        if not all(math.isfinite(value) for value in numeric_vector):
            raise ValueError(
                "An embedding contains a non-finite value."
            )

        content_hash = hashlib.sha256(
            document.page_content.encode("utf-8")
        ).hexdigest()

        if original_metadata.get("content_hash") != content_hash:
            raise ValueError(
                "A preprocessed chunk hash does not match."
            )

        chunk_metadata = {
            **classification,
            "page_number": page_number,
            "chunk_index": chunk_index,
            "content_hash": content_hash,
            "embedding_model": settings.EMBEDDING_MODEL,
            "embedding_dimensions": settings.EMBEDDING_DIMENSIONS,
            "original_source": original_metadata.get("source"),
        }

        chunks.append({
            "content": document.page_content,
            "page_number": page_number,
            "chunk_index": chunk_index,
            "content_hash": content_hash,
            "embedding": numeric_vector,
            "embedding_model": settings.EMBEDDING_MODEL,
            "metadata": chunk_metadata,
        })

    _validate_chunks(chunks, classification)

    return chunks


def _build_submission_payload(
    *,
    source: str,
    documents: list[Document],
    classification: dict,
) -> dict:
    """Prepare and validate a complete group before database connection."""

    _validate_classification(classification)

    if source != classification.get("source"):
        raise ValueError(
            "Submission source does not match classification."
        )

    if not isinstance(documents, list) or not documents:
        raise ValueError("No preprocessed documents were provided.")

    chunks = _prepare_preprocessed_chunks(
        documents,
        classification,
    )

    combined_content = "\n".join(
        chunk["content"] for chunk in chunks
    )

    document_hash = hashlib.sha256(
        combined_content.encode("utf-8")
    ).hexdigest()

    return {
        "source": source,
        "document_type": classification["document_type"],
        "access_scope": classification["access_scope"],
        "allowed_roles": classification["allowed_roles"],
        "document_hash": document_hash,
        "classification": classification,
        "chunks": chunks,
    }


def _execute_submission(
    cursor,
    payload: dict,
    uploader_id: str,
) -> dict:
    """Execute one database function call in the current transaction."""

    cursor.execute(
        """
        SELECT rag.submit_document(
            %s::text,
            %s::text,
            %s::text,
            %s::text[],
            %s::text,
            %s::uuid,
            %s::jsonb,
            %s::jsonb
        )
        """,
        (
            payload["source"],
            payload["document_type"],
            payload["access_scope"],
            payload["allowed_roles"],
            payload["document_hash"],
            uploader_id,
            Jsonb(payload["classification"]),
            Jsonb(payload["chunks"]),
        ),
    )

    row = cursor.fetchone()

    if not row or not isinstance(row[0], dict):
        raise DocumentSubmissionError(
            "The database returned an invalid submission result."
        )

    return row[0]


def _submit_payload(
    *,
    source: str,
    document_type: str,
    access_scope: str,
    allowed_roles: list[str],
    document_hash: str,
    uploader_id: str,
    classification: dict,
    chunks: list[dict],
) -> dict:
    """Submit one document using its own transaction."""

    uploader_uuid = _validate_submission_identity(uploader_id)

    _validate_classification(classification)

    if (
        source != classification.get("source")
        or document_type != classification.get("document_type")
        or access_scope != classification.get("access_scope")
        or allowed_roles != classification.get("allowed_roles")
    ):
        raise ValueError(
            "Submission fields do not match document classification."
        )

    if (
        not isinstance(document_hash, str)
        or not _SHA256_PATTERN.fullmatch(document_hash)
    ):
        raise ValueError("Document content hash is invalid.")

    _validate_chunks(chunks, classification)

    if not settings.SUPABASE_DB_URL:
        raise DocumentSubmissionError(
            "The restricted ingestion connection is not configured."
        )

    payload = {
        "source": source,
        "document_type": document_type,
        "access_scope": access_scope,
        "allowed_roles": allowed_roles,
        "document_hash": document_hash,
        "classification": classification,
        "chunks": chunks,
    }

    try:
        connection_params = _parse_submission_database_url(
            settings.SUPABASE_DB_URL
        )

        with psycopg.connect(**connection_params) as connection:
            with connection.cursor() as cursor:
                result = _execute_submission(
                    cursor,
                    payload,
                    uploader_uuid,
                )

        return result

    except DocumentSubmissionError:
        raise
    except Exception as error:
        raise DocumentSubmissionError(
            "The document submission operation failed."
        ) from error


def submit_preprocessed_groups(
    *,
    uploader_id: str,
    submissions: list[dict] | None = None,
    groups: list[dict] | None = None,
) -> list[dict]:
    """Submit multiple document groups in one atomic transaction.

    Accepts either `submissions` or `groups` for compatibility.

    All group payloads are prepared before opening the database connection.
    All database submissions use one connection and one transaction.
    """

    uploader_uuid = _validate_submission_identity(uploader_id)

    if submissions is not None and groups is not None:
        raise ValueError(
            "Provide either 'submissions' or 'groups', not both."
        )

    if submissions is None:
        submissions = groups

    if not isinstance(submissions, list) or not submissions:
        raise ValueError("No document groups were provided.")

    if len(submissions) > 5:
        raise ValueError("Too many document groups were provided.")

    # First pass: validate group structures and reject duplicate sources.
    seen_sources = set()

    for item in submissions:
        if not isinstance(item, dict):
            raise ValueError("A document submission group is invalid.")

        source = item.get("source")

        if (
            not isinstance(source, str)
            or not source.strip()
            or len(source) > 255
        ):
            raise ValueError("A document group has an invalid source.")

        if source in seen_sources:
            raise ValueError(
                f"Duplicate document source detected: {source}"
            )

        seen_sources.add(source)

        if not isinstance(item.get("documents"), list):
            raise ValueError(
                "A document group has an invalid documents collection."
            )

        if not isinstance(item.get("classification"), dict):
            raise ValueError(
                "A document group has invalid classification."
            )

    # Second pass: build and validate every payload before connecting.
    prepared_payloads = []

    for item in submissions:
        payload = _build_submission_payload(
            source=item["source"],
            documents=item["documents"],
            classification=item["classification"],
        )

        if not isinstance(payload, dict):
            raise ValueError(
                "A document group produced an invalid submission payload."
            )

        prepared_payloads.append(payload)

    if not settings.SUPABASE_DB_URL:
        raise DocumentSubmissionError(
            "The restricted ingestion connection is not configured."
        )

    # Third pass: execute every submission in one transaction.
    results = []

    try:
        connection_params = _parse_submission_database_url(
            settings.SUPABASE_DB_URL
        )

        with psycopg.connect(**connection_params) as connection:
            with connection.cursor() as cursor:
                for payload in prepared_payloads:
                    result = _execute_submission(
                        cursor,
                        payload,
                        uploader_uuid,
                    )

                    results.append({
                        "source": payload["source"],
                        "result": result,
                    })

        return results

    except DocumentSubmissionError:
        raise
    except Exception as error:
        # The psycopg connection context rolls back automatically
        # when an exception leaves the context.
        raise DocumentSubmissionError(
            "The bulk document submission operation failed. "
            "The transaction was rolled back."
        ) from error


def submit_preprocessed_group(
    *,
    source: str,
    documents: list[Document],
    classification: dict,
    uploader_id: str,
) -> dict:
    """Submit one already-classified group for approval."""

    results = submit_preprocessed_groups(
        submissions=[{
            "source": source,
            "documents": documents,
            "classification": classification,
            "group": classification.get(
                "section",
                "single_group",
            ),
        }],
        uploader_id=uploader_id,
    )

    return results[0]["result"]


def _prepare_chunks(
    content: str,
    classification: dict,
) -> list[dict]:
    """Split one text document and generate genuine embeddings."""

    _validate_classification(classification)

    if not isinstance(content, str) or not content.strip():
        raise ValueError("Document content is required.")

    document = Document(
        page_content=content,
        metadata=classification.copy(),
    )

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=settings.CHUNK_SIZE,
        chunk_overlap=settings.CHUNK_OVERLAP,
        separators=["\n\n", "\n", ". ", " ", ""],
    )

    documents = splitter.split_documents([document])

    if not documents or len(documents) > 2000:
        raise ValueError(
            "The document produced an invalid number of chunks."
        )

    embedding_model = get_embedding_model()

    vectors = embedding_model.embed_documents(
        [item.page_content for item in documents]
    )

    if not isinstance(vectors, list) or len(vectors) != len(documents):
        raise ValueError("Embedding count does not match chunk count.")

    chunks = []

    for index, (item, vector) in enumerate(zip(documents, vectors)):
        if not isinstance(vector, (list, tuple)):
            raise ValueError("An embedding has an invalid format.")

        if len(vector) != settings.EMBEDDING_DIMENSIONS:
            raise ValueError("An embedding has an invalid dimension.")

        try:
            numeric_vector = [
                float(value) for value in vector
            ]
        except (TypeError, ValueError, OverflowError) as error:
            raise ValueError(
                "An embedding contains an invalid value."
            ) from error

        if not all(math.isfinite(value) for value in numeric_vector):
            raise ValueError(
                "An embedding contains a non-finite value."
            )

        content_hash = hashlib.sha256(
            item.page_content.encode("utf-8")
        ).hexdigest()

        page_number = 1

        chunk_metadata = {
            **classification,
            "page_number": page_number,
            "chunk_index": index,
            "content_hash": content_hash,
            "embedding_model": settings.EMBEDDING_MODEL,
            "embedding_dimensions": settings.EMBEDDING_DIMENSIONS,
            "original_source": classification["source"],
        }

        chunks.append({
            "content": item.page_content,
            "page_number": page_number,
            "chunk_index": index,
            "content_hash": content_hash,
            "embedding": numeric_vector,
            "embedding_model": settings.EMBEDDING_MODEL,
            "metadata": chunk_metadata,
        })

    _validate_chunks(chunks, classification)

    return chunks


def submit_document(
    *,
    source: str,
    content: str,
    document_type: str,
    access_scope: str,
    allowed_roles: list[str],
    section: str | None,
    uploader_id: str,
) -> dict:
    """Submit a text document for approval. Never activates it."""

    if (
        not isinstance(source, str)
        or not source.strip()
        or len(source.strip()) > 255
    ):
        raise ValueError("Document source is invalid.")

    if not isinstance(content, str) or not content.strip():
        raise ValueError("Document content is required.")

    if len(content) > 2_000_000:
        raise ValueError(
            "Document content exceeds the allowed size."
        )

    if (
        not isinstance(document_type, str)
        or not document_type.strip()
        or len(document_type) > 100
    ):
        raise ValueError("Document type is invalid.")

    uploader_uuid = _validate_submission_identity(uploader_id)

    classification = {
        "source": source.strip(),
        "document_type": document_type.strip(),
        "access_scope": access_scope,
        "allowed_roles": allowed_roles,
        "classification_status": "approved",
    }

    if section is not None:
        if access_scope != "role":
            raise ValueError(
                "A section can only be assigned to role documents."
            )

        classification["section"] = section

    _validate_classification(classification)

    chunks = _prepare_chunks(content, classification)

    document_hash = hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()

    return _submit_payload(
        source=source.strip(),
        document_type=document_type.strip(),
        access_scope=access_scope,
        allowed_roles=allowed_roles,
        document_hash=document_hash,
        uploader_id=uploader_uuid,
        classification=classification,
        chunks=chunks,
    )


def _is_duplicate_db_error(error: Exception) -> bool:
    """Detect PostgreSQL unique-constraint or SQL duplicate hash rejections."""
    if getattr(error, "sqlstate", None) == "23505":
        return True
    unique_exc = getattr(getattr(psycopg, "errors", None), "UniqueViolation", None)
    if unique_exc is not None and isinstance(error, unique_exc):
        return True
    message = str(error).lower()
    return "duplicate pdf file hash" in message or "duplicate content hash" in message


def _call_submission_rpc(
    query: str,
    params: tuple,
    *,
    failure_message: str,
) -> dict:
    """Execute one restricted rag_ingest RPC inside a single transaction."""
    if not settings.SUPABASE_DB_URL:
        raise DocumentSubmissionError(
            "The restricted ingestion connection is not configured."
        )

    try:
        connection_params = _parse_submission_database_url(
            settings.SUPABASE_DB_URL
        )

        with psycopg.connect(**connection_params) as connection:
            with connection.cursor() as cursor:
                cursor.execute(query, params)
                row = cursor.fetchone()

        if not row or not isinstance(row[0], dict):
            raise DocumentSubmissionError(
                "The database returned an invalid staging response."
            )

        return row[0]

    except DocumentSubmissionError:
        raise
    except Exception as error:
        if _is_duplicate_db_error(error):
            raise DuplicateDocumentError(
                "A matching document file or content version already exists."
            ) from error
        raise DocumentSubmissionError(failure_message) from error


def _validate_sha256_or_none(value: str | None, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _SHA256_PATTERN.fullmatch(value):
        raise ValueError(f"{label} must be a 64-character lowercase SHA-256 hex string.")
    return value


def check_duplicate_document(
    *,
    file_sha256: str | None = None,
    content_hash: str | None = None,
    source: str | None = None,
    embedding_model: str | None = None,
) -> dict:
    """Check whether a PDF file SHA-256 or content hash already exists in RAG staging/registry."""
    normalized_file_sha = _validate_sha256_or_none(file_sha256, "File SHA-256")
    normalized_content_sha = _validate_sha256_or_none(content_hash, "Content SHA-256")
    normalized_source = source.strip() if isinstance(source, str) and source.strip() else None
    normalized_model = (
        embedding_model.strip()
        if isinstance(embedding_model, str) and embedding_model.strip()
        else None
    )

    if normalized_file_sha is None and normalized_content_sha is None:
        raise ValueError(
            "At least one of file_sha256 or content_hash is required."
        )

    if normalized_model is not None:
        return _call_submission_rpc(
            """
            SELECT rag.check_duplicate_document(
                %s::text,
                %s::text,
                %s::text,
                %s::text
            )
            """,
            (
                normalized_file_sha,
                normalized_content_sha,
                normalized_source,
                normalized_model,
            ),
            failure_message="The duplicate document check failed.",
        )

    return _call_submission_rpc(
        """
        SELECT rag.check_duplicate_document(
            %s::text,
            %s::text,
            %s::text
        )
        """,
        (normalized_file_sha, normalized_content_sha, normalized_source),
        failure_message="The duplicate document check failed.",
    )


def stage_pdf_draft(
    *,
    source: str,
    document_type: str,
    access_scope: str,
    allowed_roles: list[str],
    content_hash: str,
    file_sha256: str,
    uploader_id: str,
    classification: dict,
    chunks: list[dict],
    release_id: str | None = None,
) -> dict:
    """Stage a single validated PDF upload as a Draft document (never auto-published)."""
    uploader_uuid = _validate_submission_identity(uploader_id)
    normalized_release_id = (
        _validate_submission_identity(release_id)
        if release_id is not None
        else None
    )

    _validate_classification(classification)

    if (
        source != classification.get("source")
        or document_type != classification.get("document_type")
        or access_scope != classification.get("access_scope")
        or allowed_roles != classification.get("allowed_roles")
    ):
        raise ValueError("Staging fields do not match document classification.")

    normalized_content_hash = _validate_sha256_or_none(content_hash, "Content SHA-256")
    normalized_file_sha = _validate_sha256_or_none(file_sha256, "File SHA-256")
    if normalized_content_hash is None or normalized_file_sha is None:
        raise ValueError("Both content_hash and file_sha256 are required.")

    _validate_chunks(chunks, classification)

    return _call_submission_rpc(
        """
        SELECT rag.stage_document_draft(
            %s::text,
            %s::text,
            %s::text,
            %s::text[],
            %s::text,
            %s::text,
            %s::uuid,
            %s::jsonb,
            %s::jsonb,
            %s::uuid
        )
        """,
        (
            source,
            document_type,
            access_scope,
            allowed_roles,
            normalized_content_hash,
            normalized_file_sha,
            uploader_uuid,
            Jsonb(classification),
            Jsonb(chunks),
            normalized_release_id,
        ),
        failure_message="The document draft staging operation failed.",
    )


def stage_five_group_release(
    *,
    release_name: str,
    created_by: str,
    items: list[dict],
    release_type: str = "five_group_release",
) -> dict:
    """Atomically stage a validated 5-group canonical release draft inside one transaction."""
    creator_uuid = _validate_submission_identity(created_by)

    if not isinstance(release_name, str) or not release_name.strip():
        raise ValueError("Release name must be a non-empty string.")
    normalized_name = release_name.strip()
    if len(normalized_name) > 255:
        raise ValueError("Release name exceeds 255 characters.")

    if release_type not in {"five_group_release", "single_group"}:
        raise ValueError("Unsupported release_type.")

    if not isinstance(items, list) or not items:
        raise ValueError("Release items must be a non-empty list.")

    expected_canonical = {
        "shared",
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    }
    if release_type == "five_group_release":
        if len(items) != 5 or {item.get("group_key") for item in items} != expected_canonical:
            raise ValueError(
                "A five_group_release must contain all five canonical groups."
            )
    elif len(items) != 1 or items[0].get("group_key") not in expected_canonical:
        raise ValueError("A single_group release must contain one valid group.")

    serialized_items: list[dict] = []
    seen_sources: set[str] = set()
    for item in items:
        classification = item.get("classification")
        _validate_classification(classification)

        source = item.get("source")
        document_type = item.get("document_type")
        access_scope = item.get("access_scope")
        allowed_roles = item.get("allowed_roles")
        if source in seen_sources:
            raise ValueError(
                f"Release item source '{source}' is duplicated."
            )
        seen_sources.add(source)
        if (
            source != classification.get("source")
            or document_type != classification.get("document_type")
            or access_scope != classification.get("access_scope")
            or allowed_roles != classification.get("allowed_roles")
        ):
            raise ValueError(
                f"Release item '{item.get('group_key')}' fields do not match classification."
            )

        content_hash = _validate_sha256_or_none(
            item.get("content_hash"),
            "Content SHA-256",
        )
        file_sha256 = _validate_sha256_or_none(
            item.get("file_sha256"),
            "File SHA-256",
        )
        if content_hash is None or file_sha256 is None:
            raise ValueError("Each release item requires valid content_hash and file_sha256.")

        chunks = item.get("chunks")
        _validate_chunks(chunks, classification)

        serialized_items.append(
            {
                "group_key": item["group_key"],
                "source": source,
                "document_type": document_type,
                "access_scope": access_scope,
                "allowed_roles": allowed_roles,
                "content_hash": content_hash,
                "file_sha256": file_sha256,
                "classification": classification,
                "chunks": chunks,
            }
        )

    return _call_submission_rpc(
        """
        SELECT rag.create_release_with_groups(
            %s::text,
            %s::text,
            %s::uuid,
            %s::jsonb
        )
        """,
        (
            normalized_name,
            release_type,
            creator_uuid,
            Jsonb(serialized_items),
        ),
        failure_message="The release staging operation failed.",
    )
