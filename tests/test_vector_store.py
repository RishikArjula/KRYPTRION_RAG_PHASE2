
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


def test_similarity_search_filters_by_embedding_model_and_blocks_cross_model(monkeypatch):
    executed_queries = []

    class _FakeEmbeddings:
        def embed_query(self, _query: str):
            return valid_embedding()

    class _FakeExecResult:
        def __init__(self, rows):
            self._rows = rows

        def fetchall(self):
            return self._rows

    class _FakeConn:
        def __init__(self, rows):
            self._rows = rows

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            executed_queries.append((sql, params))
            if "SET search_path" in sql:
                return _FakeExecResult([])
            # Simulate SQL WHERE embedding_model = %s filtering
            model_filter = params[2]
            return _FakeExecResult([r for r in self._rows if r[9] == model_filter])

    minilm_row = (
        "MiniLM defense in depth content.",
        "shared.pdf",
        2,
        0,
        "shared",
        ["soc_analyst", "security_engineer", "it_operations", "super_admin"],
        "approved",
        True,
        "a" * 64,
        "sentence-transformers/all-MiniLM-L6-v2",
        {"embedding_dimensions": 384},
        0.2,
    )
    gemini_row = (
        "Gemini defense in depth content.",
        "shared.pdf",
        2,
        0,
        "shared",
        ["soc_analyst", "security_engineer", "it_operations", "super_admin"],
        "approved",
        True,
        "b" * 64,
        "gemini-embedding-2",
        {"embedding_dimensions": 384},
        0.2,
    )

    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr("src.vector_store.register_vector", lambda _conn: None)
    monkeypatch.setattr("psycopg.connect", lambda **_kw: _FakeConn([minilm_row, gemini_row]))

    store = SupabaseVectorStore(
        "postgresql://reader:secret@db.example.com:5432/postgres?sslmode=require"
    )

    # MiniLM query retrieves only MiniLM row
    monkeypatch.setattr("src.vector_store.settings.EMBEDDING_MODEL", "sentence-transformers/all-MiniLM-L6-v2")
    minilm_docs = store.similarity_search("What is defense in depth?", user_role="soc_analyst", k=4)
    assert len(minilm_docs) == 1
    assert minilm_docs[0].metadata["embedding_model"] == "sentence-transformers/all-MiniLM-L6-v2"
    assert "AND embedding_model = %s" in executed_queries[-1][0]
    assert executed_queries[-1][1][2] == "sentence-transformers/all-MiniLM-L6-v2"

    # Gemini query retrieves only Gemini row
    monkeypatch.setattr("src.vector_store.settings.EMBEDDING_MODEL", "gemini-embedding-2")
    gemini_docs = store.similarity_search("What is defense in depth?", user_role="soc_analyst", k=4)
    assert len(gemini_docs) == 1
    assert gemini_docs[0].metadata["embedding_model"] == "gemini-embedding-2"
    assert executed_queries[-1][1][2] == "gemini-embedding-2"


def test_similarity_search_raises_on_empty_active_corpus_and_returns_empty_when_corpus_active(monkeypatch):
    class _FakeEmbeddings:
        def embed_query(self, _text):
            return [0.1] * 384

    class _FakeRes:
        def __init__(self, rows, one=None):
            self._rows = rows
            self._one = one

        def fetchall(self):
            return self._rows

        def fetchone(self):
            return self._one

    class _FakeConn:
        def __init__(self, corpus_active: bool):
            self.corpus_active = corpus_active

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            if "EXISTS" in sql:
                return _FakeRes([], (self.corpus_active,))
            return _FakeRes([])

    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr("src.vector_store.register_vector", lambda _conn: None)
    monkeypatch.setattr("src.vector_store.settings.EMBEDDING_MODEL", "gemini-embedding-2")
    monkeypatch.setattr("src.vector_store.settings.EMBEDDING_DIMENSIONS", 384)

    store = SupabaseVectorStore(
        "postgresql://reader:secret@db.example.com:5432/postgres?sslmode=require"
    )

    monkeypatch.setattr("psycopg.connect", lambda **_kw: _FakeConn(corpus_active=False))
    with pytest.raises(RuntimeError, match="No active knowledge base chunks"):
        store.similarity_search("What is defense in depth?", user_role="soc_analyst", k=4)

    monkeypatch.setattr("psycopg.connect", lambda **_kw: _FakeConn(corpus_active=True))
    assert store.similarity_search("Out of domain query?", user_role="soc_analyst", k=4) == []


def test_lexical_search_enforces_role_and_embedding_model_filters(monkeypatch):
    executed = []

    class _FakeEmbeddings:
        def embed_query(self, _query: str):
            return valid_embedding()

    class _FakeRes:
        def __init__(self, rows):
            self._rows = rows

        def fetchall(self):
            return self._rows

    class _FakeConn:
        def __init__(self, rows):
            self._rows = rows

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            executed.append((sql, params))
            if "SET search_path" in sql:
                return _FakeRes([])
            return _FakeRes(self._rows)

    soc_row = (
        "Alert analysis asks four questions in order.",
        "KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
        9,
        0,
        "role",
        ["soc_analyst"],
        "approved",
        True,
        "c" * 64,
        "gemini-embedding-2",
        {"embedding_dimensions": 384},
        0.24,
    )

    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr("src.vector_store.register_vector", lambda _conn: None)
    monkeypatch.setattr("src.vector_store.settings.EMBEDDING_MODEL", "gemini-embedding-2")
    monkeypatch.setattr("psycopg.connect", lambda **_kw: _FakeConn([soc_row]))

    store = SupabaseVectorStore(
        "postgresql://reader:secret@db.example.com:5432/postgres?sslmode=require"
    )

    # Authorized role receives the matching row.
    soc_docs = store.lexical_search(
        "What four questions does alert analysis ask?",
        terms=["four questions", "alert"],
        user_role="soc_analyst",
        k=4,
    )
    assert len(soc_docs) == 1
    assert "allowed_roles @> ARRAY[%s]::text[]" in executed[-1][0]
    assert "AND embedding_model = %s" in executed[-1][0]

    # Defense-in-depth blocks foreign rows even if returned by a misbehaving DB mock.
    admin_docs = store.lexical_search(
        "What four questions does alert analysis ask?",
        terms=["four questions"],
        user_role="super_admin",
        k=4,
    )
    assert admin_docs == []
