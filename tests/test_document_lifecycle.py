
"""Unit tests for the Super Admin document lifecycle service."""

import json

import psycopg
import pytest

from src import document_lifecycle as lifecycle


VALID_DATABASE_URL = (
    "postgresql://rag_approval_executor:test%40password"
    "@example.supabase.com:5432/postgres?sslmode=require"
)


class FakeCursor:
    def __init__(self, result):
        self.result = result
        self.executed_sql = None
        self.executed_parameters = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, sql, parameters):
        self.executed_sql = sql
        self.executed_parameters = parameters

    def fetchone(self):
        return (self.result,)


class FakeConnection:
    def __init__(self, result):
        self.fake_cursor = FakeCursor(result)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def cursor(self):
        return self.fake_cursor


def configure_database(monkeypatch):
    monkeypatch.setattr(
        lifecycle.settings,
        "SUPABASE_APPROVAL_DB_URL",
        VALID_DATABASE_URL,
    )


def test_database_connection_parameters_are_parsed(monkeypatch):
    configure_database(monkeypatch)

    parameters = lifecycle._database_connection_parameters()

    assert parameters["host"] == "example.supabase.com"
    assert parameters["port"] == 5432
    assert parameters["dbname"] == "postgres"
    assert parameters["user"] == "rag_approval_executor"
    assert parameters["password"] == "test@password"
    assert parameters["sslmode"] == "require"
    assert parameters["connect_timeout"] == 10


@pytest.mark.parametrize(
    "database_url",
    [
        None,
        "",
        "mysql://user:password@example.com/database",
        "postgresql://user@example.com/database?sslmode=require",
        "postgresql://user:password@example.com?sslmode=require",
        "postgresql://user:password@example.com/database?sslmode=disable",
        "postgresql://user:password@example.com/database?sslmode=require&connect_timeout=5",
        "postgresql://user:password@example.com/database#fragment",
        "postgresql://user:password@example.com/database?sslmode=require&sslmode=disable",
    ],
)
def test_database_connection_parameters_reject_unsafe_urls(
    monkeypatch, database_url
):
    monkeypatch.setattr(
        lifecycle.settings,
        "SUPABASE_APPROVAL_DB_URL",
        database_url,
    )

    with pytest.raises(lifecycle.DocumentLifecycleError):
        lifecycle._database_connection_parameters()


def test_decode_json_result_accepts_dictionary():
    expected = {"status": "approved"}
    assert lifecycle._decode_json_result(expected) == expected


def test_decode_json_result_accepts_list():
    expected = [{"document_version": 1}]
    assert lifecycle._decode_json_result(expected) == expected


def test_decode_json_result_parses_json_string():
    expected = {"status": "approved"}
    assert lifecycle._decode_json_result(json.dumps(expected)) == expected


def test_decode_json_result_rejects_invalid_json():
    with pytest.raises(lifecycle.DocumentLifecycleError):
        lifecycle._decode_json_result("{invalid-json")


@pytest.mark.parametrize("value", [None, 123, True])
def test_decode_json_result_rejects_unexpected_types(value):
    with pytest.raises(lifecycle.DocumentLifecycleError):
        lifecycle._decode_json_result(value)


def test_validate_uuid_normalizes_valid_uuid():
    value = "44841868-6FF1-407E-9212-C2394D91BE48"

    assert lifecycle._validate_uuid(value, "document ID") == (
        "44841868-6ff1-407e-9212-c2394d91be48"
    )


@pytest.mark.parametrize("value", ["invalid", None, "", 123])
def test_validate_uuid_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        lifecycle._validate_uuid(value, "document ID")


def test_list_documents_calls_expected_rpc(monkeypatch):
    expected = [{"id": "document-1", "status": "approved"}]
    received = {}

    def fake_call(sql, parameters=()):
        received["sql"] = sql
        received["parameters"] = parameters
        return expected

    monkeypatch.setattr(lifecycle, "_call_lifecycle_function", fake_call)

    assert lifecycle.list_documents() == expected
    assert "rag.admin_list_documents()" in received["sql"]
    assert received["parameters"] == ()


def test_list_documents_rejects_non_list_result(monkeypatch):
    monkeypatch.setattr(
        lifecycle,
        "_call_lifecycle_function",
        lambda *args, **kwargs: {"unexpected": "object"},
    )

    with pytest.raises(lifecycle.DocumentLifecycleError):
        lifecycle.list_documents()


def test_get_document_versions_calls_expected_rpc(monkeypatch):
    expected = [{"document_version": 1}]
    received = {}

    def fake_call(sql, parameters=()):
        received["sql"] = sql
        received["parameters"] = parameters
        return expected

    monkeypatch.setattr(lifecycle, "_call_lifecycle_function", fake_call)

    result = lifecycle.get_document_versions(
        "44841868-6FF1-407E-9212-C2394D91BE48"
    )

    assert result == expected
    assert "rag.admin_document_versions" in received["sql"]
    assert received["parameters"] == (
        "44841868-6ff1-407e-9212-c2394d91be48",
    )


def test_get_document_versions_rejects_invalid_uuid(monkeypatch):
    def must_not_run(*args, **kwargs):
        pytest.fail("RPC must not run with an invalid document UUID.")

    monkeypatch.setattr(lifecycle, "_call_lifecycle_function", must_not_run)

    with pytest.raises(ValueError):
        lifecycle.get_document_versions("not-a-uuid")


def test_get_document_versions_rejects_non_list_result(monkeypatch):
    monkeypatch.setattr(
        lifecycle,
        "_call_lifecycle_function",
        lambda *args, **kwargs: {"unexpected": "object"},
    )

    with pytest.raises(lifecycle.DocumentLifecycleError):
        lifecycle.get_document_versions(
            "44841868-6ff1-407e-9212-c2394d91be48"
        )


@pytest.mark.parametrize("limit", [1, 100, 500])
def test_get_document_audit_accepts_valid_limits(monkeypatch, limit):
    received = {}

    def fake_call(sql, parameters=()):
        received["sql"] = sql
        received["parameters"] = parameters
        return []

    monkeypatch.setattr(lifecycle, "_call_lifecycle_function", fake_call)

    assert lifecycle.get_document_audit(limit) == []
    assert "rag.admin_document_audit" in received["sql"]
    assert received["parameters"] == (limit,)


@pytest.mark.parametrize(
    "limit", [0, -1, 501, True, False, "100", 1.5]
)
def test_get_document_audit_rejects_invalid_limits(monkeypatch, limit):
    def must_not_run(*args, **kwargs):
        pytest.fail("RPC must not run with an invalid audit limit.")

    monkeypatch.setattr(lifecycle, "_call_lifecycle_function", must_not_run)

    with pytest.raises(ValueError):
        lifecycle.get_document_audit(limit)


def test_get_document_audit_rejects_non_list_result(monkeypatch):
    monkeypatch.setattr(
        lifecycle,
        "_call_lifecycle_function",
        lambda *args, **kwargs: {"unexpected": "object"},
    )

    with pytest.raises(lifecycle.DocumentLifecycleError):
        lifecycle.get_document_audit()


@pytest.mark.parametrize(
    ("operation", "rpc_name", "expected_status"),
    [
        (
            lifecycle.deactivate_document,
            "rag.deactivate_document",
            "deactivated",
        ),
        (
            lifecycle.restore_document,
            "rag.restore_document",
            "approved",
        ),
    ],
)
def test_document_lifecycle_mutations_call_expected_rpc(
    monkeypatch, operation, rpc_name, expected_status
):
    received = {}

    def fake_call(sql, parameters=()):
        received["sql"] = sql
        received["parameters"] = parameters
        return {"status": expected_status}

    monkeypatch.setattr(lifecycle, "_call_lifecycle_function", fake_call)

    result = operation(
        "44841868-6ff1-407e-9212-c2394d91be48",
        "11111111-2222-4333-8444-555555555555",
    )

    assert result["status"] == expected_status
    assert rpc_name in received["sql"]
    assert received["parameters"] == (
        "44841868-6ff1-407e-9212-c2394d91be48",
        "11111111-2222-4333-8444-555555555555",
    )


@pytest.mark.parametrize(
    "operation",
    [lifecycle.deactivate_document, lifecycle.restore_document],
)
def test_document_lifecycle_mutations_reject_invalid_document_uuid(
    monkeypatch, operation
):
    def must_not_run(*args, **kwargs):
        pytest.fail("RPC must not run with an invalid document UUID.")

    monkeypatch.setattr(lifecycle, "_call_lifecycle_function", must_not_run)

    with pytest.raises(ValueError):
        operation(
            "invalid-document-id",
            "11111111-2222-4333-8444-555555555555",
        )


@pytest.mark.parametrize(
    "operation",
    [lifecycle.deactivate_document, lifecycle.restore_document],
)
def test_document_lifecycle_mutations_reject_invalid_actor_uuid(
    monkeypatch, operation
):
    def must_not_run(*args, **kwargs):
        pytest.fail("RPC must not run with an invalid actor UUID.")

    monkeypatch.setattr(lifecycle, "_call_lifecycle_function", must_not_run)

    with pytest.raises(ValueError):
        operation(
            "44841868-6ff1-407e-9212-c2394d91be48",
            "invalid-actor-id",
        )


@pytest.mark.parametrize(
    "operation",
    [lifecycle.deactivate_document, lifecycle.restore_document],
)
def test_document_lifecycle_mutations_reject_non_dictionary_result(
    monkeypatch, operation
):
    monkeypatch.setattr(
        lifecycle,
        "_call_lifecycle_function",
        lambda *args, **kwargs: [],
    )

    with pytest.raises(lifecycle.DocumentLifecycleError):
        operation(
            "44841868-6ff1-407e-9212-c2394d91be48",
            "11111111-2222-4333-8444-555555555555",
        )


def test_call_lifecycle_function_uses_database_connection(monkeypatch):
    configure_database(monkeypatch)

    fake_connection = FakeConnection({"status": "approved"})
    received = {}

    def fake_connect(**parameters):
        received["connection_parameters"] = parameters
        return fake_connection

    monkeypatch.setattr(lifecycle.psycopg, "connect", fake_connect)

    result = lifecycle._call_lifecycle_function(
        "SELECT rag.admin_list_documents()"
    )

    assert result == {"status": "approved"}
    assert received["connection_parameters"]["sslmode"] == "require"
    assert fake_connection.fake_cursor.executed_sql == (
        "SELECT rag.admin_list_documents()"
    )
    assert fake_connection.fake_cursor.executed_parameters == ()


def test_call_lifecycle_function_passes_rpc_parameters(monkeypatch):
    configure_database(monkeypatch)

    fake_connection = FakeConnection({"status": "approved"})
    monkeypatch.setattr(
        lifecycle.psycopg,
        "connect",
        lambda **parameters: fake_connection,
    )

    result = lifecycle._call_lifecycle_function(
        "SELECT rag.admin_document_versions(%s::uuid)",
        ("44841868-6ff1-407e-9212-c2394d91be48",),
    )

    assert result == {"status": "approved"}
    assert fake_connection.fake_cursor.executed_parameters == (
        "44841868-6ff1-407e-9212-c2394d91be48",
    )


def test_call_lifecycle_function_handles_database_errors(monkeypatch):
    configure_database(monkeypatch)

    def failing_connect(**parameters):
        raise psycopg.OperationalError("Synthetic connection failure.")

    monkeypatch.setattr(lifecycle.psycopg, "connect", failing_connect)

    with pytest.raises(lifecycle.DocumentLifecycleError):
        lifecycle._call_lifecycle_function(
            "SELECT rag.admin_list_documents()"
        )


def test_call_lifecycle_function_rejects_missing_result(monkeypatch):
    configure_database(monkeypatch)

    class EmptyCursor(FakeCursor):
        def fetchone(self):
            return None

    class EmptyConnection(FakeConnection):
        def __init__(self):
            self.fake_cursor = EmptyCursor(None)

    monkeypatch.setattr(
        lifecycle.psycopg,
        "connect",
        lambda **parameters: EmptyConnection(),
    )

    with pytest.raises(lifecycle.DocumentLifecycleError):
        lifecycle._call_lifecycle_function(
            "SELECT rag.admin_list_documents()"
        )
