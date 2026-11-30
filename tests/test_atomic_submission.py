
"""Tests for atomic multi-group document submission."""

from contextlib import contextmanager
from unittest.mock import MagicMock

import pytest

from src import submission


VALID_UUID = "11111111-1111-4111-8111-111111111111"


def make_payload(source="test-source"):
    return {
        "source": source,
        "document_type": "cybersecurity_knowledge",
        "access_scope": "shared",
        "allowed_roles": [
            "soc_analyst",
            "security_engineer",
            "it_operations",
            "super_admin",
        ],
        "document_hash": "a" * 64,
        "classification": {"source": source},
        "chunks": [{"content": "test"}],
    }


def make_fake_connection(fail_on_call=None):
    state = {
        "execute_calls": 0,
        "committed": False,
        "rolled_back": False,
        "connection_count": 0,
    }

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return False

        def execute(self, query, params):
            state["execute_calls"] += 1

            if state["execute_calls"] == fail_on_call:
                raise RuntimeError("Simulated database failure")

        def fetchone(self):
            return ({
                "document_id": VALID_UUID,
                "document_version": 1,
                "status": "pending",
                "chunks_submitted": 1,
            },)

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            if exc_type is None:
                state["committed"] = True
            else:
                state["rolled_back"] = True

            return False

        def cursor(self):
            return FakeCursor()

    def fake_connect(**kwargs):
        state["connection_count"] += 1
        return FakeConnection()

    return state, fake_connect


@pytest.fixture
def prepared_group_payloads(monkeypatch):
    """Replace expensive document embedding with deterministic payloads."""

    payloads = []

    def fake_build_payload(*, source, documents, classification):
        payload = make_payload(source)
        payload["classification"] = classification
        payloads.append(payload)
        return payload

    monkeypatch.setattr(
        submission,
        "_build_submission_payload",
        fake_build_payload,
    )

    return payloads


def make_groups():
    return [
        {
            "source": f"source-{index}",
            "documents": [object()],
            "classification": {"source": f"source-{index}"},
            "group": f"group-{index}",
        }
        for index in range(5)
    ]


def test_all_groups_use_one_database_connection(
    monkeypatch,
    prepared_group_payloads,
):
    state, fake_connect = make_fake_connection()

    monkeypatch.setattr(
        submission,
        "_parse_submission_database_url",
        lambda url: {"host": "test"},
    )
    monkeypatch.setattr(
        submission.settings,
        "SUPABASE_DB_URL",
        "postgresql://test",
    )
    monkeypatch.setattr(
        submission.psycopg,
        "connect",
        fake_connect,
    )

    results = submission.submit_preprocessed_groups(
        submissions=make_groups(),
        uploader_id=VALID_UUID,
    )

    assert len(results) == 5
    assert state["connection_count"] == 1
    assert state["execute_calls"] == 5
    assert state["committed"] is True
    assert state["rolled_back"] is False


def test_database_failure_rolls_back_entire_batch(
    monkeypatch,
    prepared_group_payloads,
):
    state, fake_connect = make_fake_connection(fail_on_call=3)

    monkeypatch.setattr(
        submission,
        "_parse_submission_database_url",
        lambda url: {"host": "test"},
    )
    monkeypatch.setattr(
        submission.settings,
        "SUPABASE_DB_URL",
        "postgresql://test",
    )
    monkeypatch.setattr(
        submission.psycopg,
        "connect",
        fake_connect,
    )

    with pytest.raises(submission.DocumentSubmissionError):
        submission.submit_preprocessed_groups(
            submissions=make_groups(),
            uploader_id=VALID_UUID,
        )

    assert state["connection_count"] == 1
    assert state["execute_calls"] == 3
    assert state["committed"] is False
    assert state["rolled_back"] is True


def test_duplicate_sources_are_rejected_before_database_connection(
    monkeypatch,
    prepared_group_payloads,
):
    state, fake_connect = make_fake_connection()

    monkeypatch.setattr(
        submission,
        "_parse_submission_database_url",
        lambda url: {"host": "test"},
    )
    monkeypatch.setattr(
        submission.settings,
        "SUPABASE_DB_URL",
        "postgresql://test",
    )
    monkeypatch.setattr(
        submission.psycopg,
        "connect",
        fake_connect,
    )

    groups = make_groups()
    groups[1]["source"] = groups[0]["source"]

    with pytest.raises(ValueError, match="Duplicate"):
        submission.submit_preprocessed_groups(
            submissions=groups,
            uploader_id=VALID_UUID,
        )

    assert state["connection_count"] == 0


def test_invalid_uploader_is_rejected_before_database_connection(
    monkeypatch,
    prepared_group_payloads,
):
    state, fake_connect = make_fake_connection()

    monkeypatch.setattr(
        submission,
        "_parse_submission_database_url",
        lambda url: {"host": "test"},
    )
    monkeypatch.setattr(
        submission.settings,
        "SUPABASE_DB_URL",
        "postgresql://test",
    )
    monkeypatch.setattr(
        submission.psycopg,
        "connect",
        fake_connect,
    )

    with pytest.raises(ValueError, match="Uploader"):
        submission.submit_preprocessed_groups(
            submissions=make_groups(),
            uploader_id="not-a-uuid",
        )

    assert state["connection_count"] == 0
