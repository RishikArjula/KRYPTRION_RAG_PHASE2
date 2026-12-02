
"""Supabase PostgreSQL pgvector storage operations."""

import logging
import math
import re
from collections.abc import Sequence
from numbers import Real
from urllib.parse import parse_qs, unquote, urlsplit

import psycopg
from pgvector import Vector
from pgvector.psycopg import register_vector
from langchain_core.documents import Document

from src.access_control import (
    normalize_role,
    can_access_document,
)
from src.classification import validate_document_metadata
from src.config import settings
from src.diagnostics import PipelineStageError, format_safe_error_fields
from src.embeddings import get_embedding_model


logger = logging.getLogger(__name__)


class KnowledgeBaseNotReadyError(PipelineStageError):
    """Raised when no active approved chunks exist for the active embedding model."""

    def __init__(self, message: str) -> None:
        super().__init__(message, stage="knowledge_base_not_ready")


def _parse_reader_database_url(database_url: str) -> dict:
    """Parse a read-only PostgreSQL connection URL safely."""

    try:
        parsed = urlsplit(database_url)

        if parsed.scheme not in {"postgres", "postgresql"}:
            raise ValueError("Unsupported database URL scheme.")

        if (
            not parsed.hostname
            or not parsed.username
            or parsed.password is None
            or not parsed.path
            or parsed.path == "/"
            or parsed.fragment
        ):
            raise ValueError("Incomplete database connection URL.")

        query = parse_qs(parsed.query, strict_parsing=True)

        if set(query) - {"sslmode"}:
            raise ValueError("Unsupported connection URL parameter.")

        sslmode = query.get("sslmode", ["require"])

        if len(sslmode) != 1 or sslmode[0] != "require":
            raise ValueError("Reader connections require SSL.")

        port = parsed.port or 5432

        if not 1 <= port <= 65535:
            raise ValueError("Invalid database port.")

        return {
            "host": parsed.hostname,
            "port": port,
            "dbname": unquote(parsed.path.lstrip("/")),
            "user": unquote(parsed.username),
            "password": unquote(parsed.password),
            "sslmode": "require",
            "connect_timeout": 10,
        }

    except (ValueError, TypeError) as error:
        raise ValueError(
            "Invalid RAG reader database connection URL."
        ) from error


class SupabaseVectorStore:
    """PostgreSQL vector store using a dedicated RAG reader connection."""

    def __init__(self, conninfo: str):
        if not isinstance(conninfo, str) or not conninfo.strip():
            raise ValueError(
                "A dedicated RAG reader database connection is required."
            )

        self.connection_parameters = _parse_reader_database_url(conninfo)
        try:
            self.embeddings = get_embedding_model()
        except Exception as error:
            logger.error(
                "Embedding model initialization failed (%s)",
                format_safe_error_fields(error, default_stage="embedding_init"),
            )
            raise PipelineStageError(
                "Embedding provider initialization failed.",
                stage="embedding_init",
            ) from error

    @staticmethod
    def validate_chunk(document: Document, index: int) -> dict:
        """Validate required ingestion metadata before database writes."""

        if not isinstance(document, Document):
            raise TypeError(f"Invalid document at chunk {index}.")

        if (
            not isinstance(document.page_content, str)
            or not document.page_content.strip()
        ):
            raise ValueError(f"Empty document content at chunk {index}.")

        metadata = dict(document.metadata)

        if not validate_document_metadata(metadata):
            raise PermissionError(
                f"Invalid classification metadata at chunk {index}."
            )

        roles = metadata["allowed_roles"]

        if metadata["access_scope"] == "shared":
            if any(
                not can_access_document(role, metadata)
                for role in roles
            ):
                raise PermissionError(
                    f"Invalid shared permissions at chunk {index}."
                )
        else:
            if (
                len(roles) != 1
                or not can_access_document(roles[0], metadata)
            ):
                raise PermissionError(
                    f"Invalid role permissions at chunk {index}."
                )

        page_number = metadata.get(
            "page_number",
            metadata.get("page"),
        )
        chunk_index = metadata.get("chunk_index")

        if (
            isinstance(page_number, bool)
            or not isinstance(page_number, int)
            or page_number < 1
        ):
            raise ValueError(
                f"Invalid page number at chunk {index}."
            )

        if (
            isinstance(chunk_index, bool)
            or not isinstance(chunk_index, int)
            or chunk_index < 0
        ):
            raise ValueError(
                f"Invalid chunk index at chunk {index}."
            )

        content_hash = metadata.get("content_hash")

        if (
            not isinstance(content_hash, str)
            or not re.fullmatch(r"[a-f0-9]{64}", content_hash)
        ):
            raise ValueError(
                f"Invalid content hash at chunk {index}."
            )

        if metadata.get("embedding_model") != settings.EMBEDDING_MODEL:
            raise ValueError(
                f"Embedding model mismatch at chunk {index}."
            )

        if (
            metadata.get("embedding_dimensions")
            != settings.EMBEDDING_DIMENSIONS
        ):
            raise ValueError(
                f"Embedding dimensions mismatch at chunk {index}."
            )

        return metadata

    @staticmethod
    def _validate_query_embedding(query_vector) -> list[float]:
        """Validate and normalize an embedding before database access."""

        if (
            not isinstance(query_vector, Sequence)
            or isinstance(query_vector, (str, bytes))
        ):
            raise ValueError("Invalid query embedding.")

        if len(query_vector) != settings.EMBEDDING_DIMENSIONS:
            raise ValueError("Query embedding dimension mismatch.")

        validated_vector = []

        for value in query_vector:
            if isinstance(value, bool) or not isinstance(value, Real):
                raise ValueError("Query embedding contains invalid values.")

            numeric_value = float(value)

            if not math.isfinite(numeric_value):
                raise ValueError("Query embedding contains non-finite values.")

            validated_vector.append(numeric_value)

        return validated_vector

    def _connect(self):
        """Open a database connection and register pgvector."""

        conn = psycopg.connect(**self.connection_parameters)

        try:
            conn.execute(
                "SET search_path TO extensions, rag, public"
            )
            register_vector(conn)
            return conn

        except Exception:
            conn.close()
            raise

    def add_documents(
        self,
        documents: Sequence[Document],
    ) -> int:
        """
        Legacy direct insertion method.

        Reader accounts are read-only. Document ingestion must use
        the separately restricted rag.submit_document workflow.
        """

        raise PermissionError(
            "Direct vector insertion is disabled. "
            "Use the controlled document submission workflow."
        )

    def similarity_search(
        self,
        query: str,
        user_role: str,
        k: int = 4,
    ) -> list[Document]:
        """Search active, approved chunks authorized for the supplied role."""

        role = normalize_role(user_role)

        if role is None:
            raise PermissionError("Invalid user role.")

        if not isinstance(query, str) or not query.strip():
            raise ValueError("A valid search query is required.")

        if isinstance(k, bool) or not isinstance(k, int) or k < 1:
            raise ValueError("Search result count must be positive.")

        stage = "embedding_query"
        try:
            query_vector = self.embeddings.embed_query(query.strip())
            query_vector = self._validate_query_embedding(query_vector)
            vector = Vector(query_vector)

            stage = "db_connect"
            with self._connect() as conn:
                stage = "vector_search"
                rows = conn.execute(
                    """
                    SELECT
                        content,
                        source,
                        page_number,
                        chunk_index,
                        access_scope,
                        allowed_roles,
                        classification_status,
                        is_active,
                        content_hash,
                        embedding_model,
                        metadata,
                        embedding <=> %s AS distance
                    FROM rag.document_chunks
                    WHERE classification_status = 'approved'
                      AND is_active = TRUE
                      AND allowed_roles @> ARRAY[%s]::text[]
                      AND access_scope IN ('shared', 'role')
                      AND embedding_model = %s
                      AND embedding <=> %s <= %s
                    ORDER BY embedding <=> %s
                    LIMIT %s
                    """,
                    (
                        vector,
                        role,
                        settings.EMBEDDING_MODEL,
                        vector,
                        settings.RETRIEVER_MAX_DISTANCE,
                        vector,
                        k,
                    ),
                ).fetchall()

                if not rows:
                    corpus_row = conn.execute(
                        """
                        SELECT EXISTS (
                            SELECT 1
                            FROM rag.document_chunks
                            WHERE classification_status = 'approved'
                              AND is_active = TRUE
                              AND embedding_model = %s
                              AND vector_dims(embedding) = %s
                        )
                        """,
                        (
                            settings.EMBEDDING_MODEL,
                            settings.EMBEDDING_DIMENSIONS,
                        ),
                    ).fetchone()
                    if not corpus_row or not corpus_row[0]:
                        raise KnowledgeBaseNotReadyError(
                            "No active knowledge base chunks are available for the configured embedding model."
                        )

            results = []

            for row in rows:
                (
                    content,
                    source,
                    page_number,
                    chunk_index,
                    access_scope,
                    allowed_roles,
                    classification_status,
                    is_active,
                    content_hash,
                    embedding_model,
                    extra_metadata,
                    distance,
                ) = row

                if (
                    not isinstance(content, str)
                    or not content.strip()
                    or not isinstance(extra_metadata, dict)
                    or not isinstance(allowed_roles, (list, tuple))
                    or not isinstance(is_active, bool)
                    or isinstance(distance, bool)
                    or not isinstance(distance, Real)
                    or not math.isfinite(float(distance))
                ):
                    logger.warning(
                        "Skipping malformed vector search result."
                    )
                    continue

                metadata = dict(extra_metadata)

                metadata.update({
                    "source": source,
                    "page_number": page_number,
                    "chunk_index": chunk_index,
                    "access_scope": access_scope,
                    "allowed_roles": list(allowed_roles),
                    "classification_status": classification_status,
                    "is_active": is_active,
                    "content_hash": content_hash,
                    "embedding_model": embedding_model,
                    "embedding_dimensions": settings.EMBEDDING_DIMENSIONS,
                    "similarity_distance": float(distance),
                })

                if not can_access_document(role, metadata):
                    continue

                results.append(
                    Document(
                        page_content=content,
                        metadata=metadata,
                    )
                )

            return results

        except (ValueError, PermissionError, KnowledgeBaseNotReadyError):
            raise

        except Exception as error:
            logger.error(
                "Supabase vector search failed (%s)",
                format_safe_error_fields(error, default_stage=stage),
            )
            raise PipelineStageError(
                "Supabase vector search failed. "
                "Check the reader connection and database permissions.",
                stage=stage,
            ) from error

    def lexical_search(
        self,
        query: str,
        terms: Sequence[str],
        user_role: str,
        k: int = 4,
    ) -> list[Document]:
        """Search active, approved, authorized chunks matching lexical terms."""

        role = normalize_role(user_role)

        if role is None:
            raise PermissionError("Invalid user role.")

        if not isinstance(query, str) or not query.strip():
            raise ValueError("A valid search query is required.")

        if isinstance(k, bool) or not isinstance(k, int) or k < 1:
            raise ValueError("Search result count must be positive.")

        clean_terms: list[str] = []
        for raw_term in terms:
            if not isinstance(raw_term, str):
                continue
            normalized = " ".join(raw_term.strip().lower().split())
            if len(normalized) >= 3 and normalized not in clean_terms:
                clean_terms.append(normalized)
            if len(clean_terms) >= 6:
                break

        if not clean_terms:
            return []

        stage = "embedding_query"
        try:
            query_vector = self.embeddings.embed_query(query.strip())
            query_vector = self._validate_query_embedding(query_vector)
            vector = Vector(query_vector)

            like_patterns = [f"%{term}%" for term in clean_terms]
            score_expr = " + ".join(
                ["CASE WHEN content ILIKE %s THEN 1 ELSE 0 END"] * len(like_patterns)
            )
            any_ilike = " OR ".join(["content ILIKE %s"] * len(like_patterns))

            sql = f"""
                SELECT
                    content,
                    source,
                    page_number,
                    chunk_index,
                    access_scope,
                    allowed_roles,
                    classification_status,
                    is_active,
                    content_hash,
                    embedding_model,
                    metadata,
                    embedding <=> %s AS distance
                FROM rag.document_chunks
                WHERE classification_status = 'approved'
                  AND is_active = TRUE
                  AND allowed_roles @> ARRAY[%s]::text[]
                  AND access_scope IN ('shared', 'role')
                  AND embedding_model = %s
                  AND embedding <=> %s <= %s
                  AND ({any_ilike})
                ORDER BY ({score_expr}) DESC, embedding <=> %s
                LIMIT %s
            """
            params = (
                vector,
                role,
                settings.EMBEDDING_MODEL,
                vector,
                settings.RETRIEVER_MAX_DISTANCE,
                *like_patterns,
                *like_patterns,
                vector,
                k,
            )

            stage = "db_connect"
            with self._connect() as conn:
                stage = "vector_search"
                rows = conn.execute(sql, params).fetchall()

            results = []
            for row in rows:
                (
                    content,
                    source,
                    page_number,
                    chunk_index,
                    access_scope,
                    allowed_roles,
                    classification_status,
                    is_active,
                    content_hash,
                    embedding_model,
                    extra_metadata,
                    distance,
                ) = row

                if (
                    not isinstance(content, str)
                    or not content.strip()
                    or not isinstance(extra_metadata, dict)
                    or not isinstance(allowed_roles, (list, tuple))
                    or not isinstance(is_active, bool)
                    or isinstance(distance, bool)
                    or not isinstance(distance, Real)
                    or not math.isfinite(float(distance))
                ):
                    logger.warning(
                        "Skipping malformed lexical search result."
                    )
                    continue

                metadata = dict(extra_metadata)
                metadata.update({
                    "source": source,
                    "page_number": page_number,
                    "chunk_index": chunk_index,
                    "access_scope": access_scope,
                    "allowed_roles": list(allowed_roles),
                    "classification_status": classification_status,
                    "is_active": is_active,
                    "content_hash": content_hash,
                    "embedding_model": embedding_model,
                    "embedding_dimensions": settings.EMBEDDING_DIMENSIONS,
                    "similarity_distance": float(distance),
                })

                if not can_access_document(role, metadata):
                    continue

                results.append(
                    Document(
                        page_content=content,
                        metadata=metadata,
                    )
                )

            return results

        except (ValueError, PermissionError):
            raise

        except Exception as error:
            logger.error(
                "Supabase lexical search failed (%s)",
                format_safe_error_fields(error, default_stage=stage),
            )
            raise PipelineStageError(
                "Supabase vector search failed. "
                "Check the reader connection and database permissions.",
                stage=stage,
            ) from error
