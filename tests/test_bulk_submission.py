
import pytest

from src import submission


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, query, params):
        self.connection.execute_count += 1

        if self.connection.fail_on_execute == self.connection.execute_count:
            raise RuntimeError("Simulated database failure")

        self.connection.results.append({
            "status": "pending",
            "chunks_submitted": len(params[7].obj),
        })

    def fetchone(self):
        return (self.connection.results[-1],)


class FakeConnection:
    def __init__(self, fail_on_execute=None):
        self.fail_on_execute = fail_on_execute
        self.execute_count = 0
        self.results = []
        self.rolled_back = False
        self.committed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.committed = True
        else:
            self.rolled_back = True

        return False

    def cursor(self):
        return FakeCursor(self)


def make_groups():
    groups = []

    roles = [
        ("shared", ["soc_analyst", "security_engineer",
                    "it_operations", "super_admin"]),
        ("soc_analyst", ["soc_analyst"]),
        ("security_engineer", ["security_engineer"]),
        ("it_operations", ["it_operations"]),
        ("super_admin", ["super_admin"]),
    ]

    for name, allowed_roles in roles:
        scope = "shared" if name == "shared" else "role"
        source = f"test-document::{name}"

        classification = {
            "source": source,
            "document_type": "cybersecurity_knowledge",
            "access_scope": scope,
            "allowed_roles": allowed_roles,
            "classification_status": "approved",
        }

        if scope == "role":
            classification["section"] = name

        groups.append({
            "group": name,
            "source": source,
            "classification": classification,
            "documents": [object()],
        })

    return groups


def fake_chunks(documents, classification):
    return [{
        "content": f"Content for {classification['source']}",
        "page_number": 1,
        "chunk_index": 0,
        "content_hash": "a" * 64,
        "embedding": [0.0] * 384,
        "embedding_model": submission.settings.EMBEDDING_MODEL,
        "metadata": classification.copy(),
    }]


def configure_submission(monkeypatch, connection):
    monkeypatch.setattr(
        submission,
        "_prepare_preprocessed_chunks",
        fake_chunks,
    )
    monkeypatch.setattr(
        submission,
        "_parse_submission_database_url",
        lambda value: {"host": "mock"},
    )
    monkeypatch.setattr(
        submission.settings,
        "SUPABASE_DB_URL",
        "postgresql://mock",
    )
    monkeypatch.setattr(
        submission.psycopg,
        "connect",
        lambda **kwargs: connection,
    )


def test_bulk_submission_uses_one_transaction(monkeypatch):
    connection = FakeConnection()
    configure_submission(monkeypatch, connection)

    results = submission.submit_preprocessed_groups(
        groups=make_groups(),
        uploader_id="11111111-1111-4111-8111-111111111111",
    )

    assert len(results) == 5
    assert connection.execute_count == 5
    assert connection.committed is True
    assert connection.rolled_back is False


def test_bulk_submission_rolls_back_on_failure(monkeypatch):
    connection = FakeConnection(fail_on_execute=3)
    configure_submission(monkeypatch, connection)

    with pytest.raises(submission.DocumentSubmissionError):
        submission.submit_preprocessed_groups(
            groups=make_groups(),
            uploader_id="11111111-1111-4111-8111-111111111111",
        )

    assert connection.execute_count == 3
    assert connection.rolled_back is True
    assert connection.committed is False


def test_bulk_submission_prepares_all_groups_before_connect(monkeypatch):
    connection = FakeConnection()
    configure_submission(monkeypatch, connection)

    call_count = 0

    def fail_during_preparation(documents, classification):
        nonlocal call_count
        call_count += 1

        if call_count == 3:
            raise ValueError("Simulated embedding preparation failure")

        return fake_chunks(documents, classification)

    monkeypatch.setattr(
        submission,
        "_prepare_preprocessed_chunks",
        fail_during_preparation,
    )

    with pytest.raises(ValueError):
        submission.submit_preprocessed_groups(
            groups=make_groups(),
            uploader_id="11111111-1111-4111-8111-111111111111",
        )

    assert call_count == 3
    assert connection.execute_count == 0
    assert connection.committed is False
    assert connection.rolled_back is False


def test_bulk_submission_rejects_duplicate_sources(monkeypatch):
    connection = FakeConnection()
    configure_submission(monkeypatch, connection)

    groups = make_groups()
    groups[1]["source"] = groups[0]["source"]
    groups[1]["classification"]["source"] = groups[0]["source"]

    with pytest.raises(ValueError, match="Duplicate"):
        submission.submit_preprocessed_groups(
            groups=groups,
            uploader_id="11111111-1111-4111-8111-111111111111",
        )

    assert connection.execute_count == 0
