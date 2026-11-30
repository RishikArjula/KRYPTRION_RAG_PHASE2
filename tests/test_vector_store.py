
import math

import pytest

from src.vector_store import SupabaseVectorStore


def valid_embedding():
    return [0.1] * 384


def test_valid_query_embedding():
    result = SupabaseVectorStore._validate_query_embedding(
        valid_embedding()
    )

    assert len(result) == 384
    assert all(isinstance(value, float) for value in result)


@pytest.mark.parametrize(
    "embedding",
    [
        [0.1] * 383,
        [0.1] * 385,
        None,
        "invalid",
        [0.1] * 383 + [float("nan")],
        [0.1] * 383 + [float("inf")],
        [0.1] * 383 + [True],
        [0.1] * 383 + ["invalid"],
    ],
)
def test_invalid_query_embedding_is_rejected(embedding):
    with pytest.raises(ValueError):
        SupabaseVectorStore._validate_query_embedding(embedding)


def test_invalid_role_is_rejected_before_embedding():
    store = SupabaseVectorStore.__new__(SupabaseVectorStore)

    class EmbeddingMustNotRun:
        def embed_query(self, query):
            pytest.fail("Embedding should not run for an invalid role.")

    store.embeddings = EmbeddingMustNotRun()

    with pytest.raises(PermissionError):
        store.similarity_search(
            query="Test query",
            user_role="unknown_role",
        )


@pytest.mark.parametrize(
    "query",
    ["", "   ", None, 123],
)
def test_invalid_query_is_rejected(query):
    store = SupabaseVectorStore.__new__(SupabaseVectorStore)

    with pytest.raises(ValueError):
        store.similarity_search(
            query=query,
            user_role="soc_analyst",
        )


@pytest.mark.parametrize("k", [0, -1, True, 1.5, "4"])
def test_invalid_result_count_is_rejected(k):
    store = SupabaseVectorStore.__new__(SupabaseVectorStore)

    with pytest.raises(ValueError):
        store.similarity_search(
            query="Test query",
            user_role="soc_analyst",
            k=k,
        )


def test_direct_insertion_remains_disabled():
    store = SupabaseVectorStore.__new__(SupabaseVectorStore)

    with pytest.raises(PermissionError):
        store.add_documents([])


def test_valid_embedding_rejects_boolean_values():
    embedding = valid_embedding()
    embedding[0] = True

    with pytest.raises(ValueError):
        SupabaseVectorStore._validate_query_embedding(embedding)


def test_valid_embedding_rejects_infinite_values():
    embedding = valid_embedding()
    embedding[0] = math.inf

    with pytest.raises(ValueError):
        SupabaseVectorStore._validate_query_embedding(embedding)


def test_similarity_search_sanitizes_exception_logging(
    monkeypatch,
    caplog,
):
    secret_dsn_error = RuntimeError(
        "FATAL password authentication failed for "
        "postgresql://user:SuperSecretPassword123@db.host/db"
    )

    class FakeEmbeddings:
        def embed_query(self, _query: str):
            return valid_embedding()

    def failing_connect(*_args, **_kwargs):
        raise secret_dsn_error

    monkeypatch.setattr(
        "src.vector_store.get_embedding_model",
        lambda: FakeEmbeddings(),
    )
    monkeypatch.setattr("psycopg.connect", failing_connect)

    store = SupabaseVectorStore(
        "postgresql://reader:secret@db.example.com:5432/postgres?sslmode=require"
    )

    with caplog.at_level("ERROR", logger="src.vector_store"):
        with pytest.raises(RuntimeError, match="Supabase vector search failed"):
            store.similarity_search(
                "What is CVE?",
                user_role="soc_analyst",
                k=2,
            )

    assert "RuntimeError" in caplog.text
    assert "SuperSecretPassword123" not in caplog.text
    assert "postgresql://" not in caplog.text
