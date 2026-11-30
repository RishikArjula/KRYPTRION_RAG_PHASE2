
import pytest

from src.retriever import retrieve_documents


class MockVectorStore:
    def __init__(self, results=None, error=None):
        self.results = results if results is not None else []
        self.error = error
        self.calls = []

    def similarity_search(self, query, user_role, k):
        self.calls.append({
            "query": query,
            "user_role": user_role,
            "k": k,
        })

        if self.error:
            raise self.error

        return self.results


def test_retrieve_documents_success(monkeypatch):
    documents = ["document_1", "document_2"]
    store = MockVectorStore(results=documents)

    monkeypatch.setattr(
        "src.retriever.settings.RETRIEVER_K",
        5,
    )

    result = retrieve_documents(
        store,
        "  Find suspicious activity  ",
        "soc_analyst",
    )

    assert result == documents
    assert store.calls == [{
        "query": "Find suspicious activity",
        "user_role": "soc_analyst",
        "k": 5,
    }]


def test_retrieve_documents_normalizes_role():
    store = MockVectorStore()

    retrieve_documents(
        store,
        "Investigate alert",
        " SOC_ANALYST ",
    )

    assert store.calls[0]["user_role"] == "soc_analyst"


@pytest.mark.parametrize(
    "invalid_role",
    ["unknown_role", "", None, 123],
)
def test_retrieve_documents_rejects_invalid_role(invalid_role):
    store = MockVectorStore()

    with pytest.raises(PermissionError):
        retrieve_documents(
            store,
            "Investigate alert",
            invalid_role,
        )

    assert store.calls == []


@pytest.mark.parametrize(
    "question",
    ["", "   ", None, 123],
)
def test_retrieve_documents_rejects_invalid_question(question):
    store = MockVectorStore()

    with pytest.raises(ValueError):
        retrieve_documents(
            store,
            question,
            "soc_analyst",
        )

    assert store.calls == []


def test_retrieve_documents_propagates_permission_error():
    store = MockVectorStore(
        error=PermissionError("Access denied.")
    )

    with pytest.raises(PermissionError, match="Access denied"):
        retrieve_documents(
            store,
            "Investigate alert",
            "soc_analyst",
        )


def test_retrieve_documents_propagates_value_error():
    store = MockVectorStore(
        error=ValueError("Invalid query.")
    )

    with pytest.raises(ValueError, match="Invalid query"):
        retrieve_documents(
            store,
            "Investigate alert",
            "soc_analyst",
        )


def test_retrieve_documents_hides_internal_errors():
    store = MockVectorStore(
        error=RuntimeError("Sensitive database details")
    )

    with pytest.raises(RuntimeError) as error:
        retrieve_documents(
            store,
            "Investigate alert",
            "soc_analyst",
        )

    assert str(error.value) == (
        "Document retrieval is temporarily unavailable."
    )
    assert "Sensitive database details" not in str(error.value)


def test_retrieve_documents_rejects_unexpected_response():
    store = MockVectorStore(results=None)
    store.results = "unexpected response"

    with pytest.raises(
        RuntimeError,
        match="Document retrieval is temporarily unavailable.",
    ):
        retrieve_documents(
            store,
            "Investigate alert",
            "soc_analyst",
        )

