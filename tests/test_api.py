
"""Tests for the KRYPTRION FastAPI endpoints."""

from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

import api
from src import approval
from src.auth import get_current_identity


TEST_DOCUMENT_ID = "44841868-6ff1-407e-9212-c2394d91be48"
TEST_USER_ID = "11111111-2222-4333-8444-555555555555"

SHARED_ROLES = [
    "soc_analyst",
    "security_engineer",
    "it_operations",
    "super_admin",
]


@pytest.fixture
def client():
    api.app.dependency_overrides.clear()

    with TestClient(api.app) as test_client:
        yield test_client

    api.app.dependency_overrides.clear()


def set_identity(role="soc_analyst", status="approved", user_id=TEST_USER_ID):
    api.app.dependency_overrides[get_current_identity] = lambda: {
        "user_id": user_id,
        "role": role,
        "account_status": status,
    }


def valid_submission_payload():
    return {
        "source": "KRYPTRION_SYNTHETIC_SHARED_TEST",
        "content": "Synthetic cybersecurity fundamentals test content.",
        "document_type": "cybersecurity_knowledge",
        "access_scope": "shared",
        "allowed_roles": SHARED_ROLES,
        "section": None,
    }


def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_root_endpoint(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "running"


def test_chat_rejects_unauthenticated_request(client):
    response = client.post(
        "/api/v1/chat",
        json={"question": "How should an alert be investigated?"},
    )
    assert response.status_code == 401


def test_chat_rejects_invalid_question(client):
    set_identity()
    response = client.post(
        "/api/v1/chat",
        json={"question": " "},
    )
    assert response.status_code == 422


def test_chat_rejects_user_supplied_role(client):
    set_identity()
    response = client.post(
        "/api/v1/chat",
        json={
            "question": "Investigate this alert",
            "role": "super_admin",
        },
    )
    assert response.status_code == 422


@pytest.mark.parametrize(
    "assigned_role",
    ["soc_analyst", "security_engineer", "it_operations", "super_admin"],
)
def test_chat_uses_authenticated_role(client, monkeypatch, assigned_role):
    set_identity(role=assigned_role)
    received = {}

    def fake_answer_question(question, user_role, account_status):
        received.update({
            "question": question,
            "role": user_role,
            "status": account_status,
        })
        return {
            "answer": "Test answer based on authorized references.",
            "sources": [{"source": "test.pdf", "page": 1}],
            "retrieved_chunks": 1,
        }

    monkeypatch.setattr(api, "answer_question", fake_answer_question)

    response = client.post(
        "/api/v1/chat",
        json={"question": "How should an alert be investigated?"},
    )

    assert response.status_code == 200
    assert received["role"] == assigned_role
    assert received["status"] == "approved"


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("soc_analyst", "approved"),
        ("security_engineer", "approved"),
        ("it_operations", "approved"),
        ("super_admin", "pending"),
        ("super_admin", "disabled"),
        ("super_admin", "rejected"),
    ],
)
def test_document_decision_rejects_unauthorized_identity(
    client, monkeypatch, role, status
):
    set_identity(role=role, status=status)

    def approval_must_not_run(**kwargs):
        pytest.fail("Approval must not run for this identity.")

    monkeypatch.setattr(api, "approve_document", approval_must_not_run)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/decision",
        json={"decision": "approved"},
    )
    assert response.status_code == 403


def test_document_decision_rejects_unauthenticated_request(client):
    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/decision",
        json={"decision": "approved"},
    )
    assert response.status_code == 401


def test_document_decision_rejects_invalid_approver_identity(client, monkeypatch):
    set_identity(role="super_admin", user_id="not-a-uuid")

    def approval_must_not_run(**kwargs):
        pytest.fail("Approval must not run for invalid identity.")

    monkeypatch.setattr(api, "approve_document", approval_must_not_run)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/decision",
        json={"decision": "approved"},
    )
    assert response.status_code == 403


def test_document_decision_uses_verified_super_admin_identity(
    client, monkeypatch
):
    set_identity(role="super_admin")
    received = {}

    def fake_approve_document(**kwargs):
        received.update(kwargs)
        return {
            "decision": "approved",
            "document_id": TEST_DOCUMENT_ID,
            "chunks_activated": 1,
        }

    monkeypatch.setattr(api, "approve_document", fake_approve_document)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/decision",
        json={
            "decision": "approved",
            "remarks": "Approved test document",
        },
    )

    assert response.status_code == 200
    assert received["document_id"] == TEST_DOCUMENT_ID
    assert received["approver_id"] == TEST_USER_ID


def test_document_decision_rejects_client_supplied_approver_id(client):
    set_identity(role="super_admin")

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/decision",
        json={
            "decision": "approved",
            "approver_id": "99999999-2222-4333-8444-555555555555",
        },
    )
    assert response.status_code == 422


def test_document_decision_rejects_invalid_decision(client):
    set_identity(role="super_admin")

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/decision",
        json={"decision": "activate"},
    )
    assert response.status_code == 422


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("soc_analyst", "approved"),
        ("security_engineer", "approved"),
        ("it_operations", "approved"),
        ("super_admin", "pending"),
        ("super_admin", "disabled"),
        ("super_admin", "rejected"),
    ],
)
def test_submission_rejects_unauthorized_identity(
    client, monkeypatch, role, status
):
    set_identity(role=role, status=status)

    def submission_must_not_run(**kwargs):
        pytest.fail("Submission must not run for this identity.")

    monkeypatch.setattr(api, "submit_document", submission_must_not_run)

    response = client.post(
        "/api/v1/admin/documents/submit",
        json=valid_submission_payload(),
    )
    assert response.status_code == 403


def test_submission_rejects_unauthenticated_request(client):
    response = client.post(
        "/api/v1/admin/documents/submit",
        json=valid_submission_payload(),
    )
    assert response.status_code == 401


def test_submission_rejects_invalid_super_admin_identity(client, monkeypatch):
    set_identity(role="super_admin", user_id="not-a-uuid")

    def submission_must_not_run(**kwargs):
        pytest.fail("Submission must not run for invalid identity.")

    monkeypatch.setattr(api, "submit_document", submission_must_not_run)

    response = client.post(
        "/api/v1/admin/documents/submit",
        json=valid_submission_payload(),
    )
    assert response.status_code == 403


def test_legacy_submission_route_is_disabled_for_super_admin(client, monkeypatch):
    set_identity(role="super_admin")

    def submission_must_not_run(**kwargs):
        pytest.fail("Legacy pending submission must not run in Phase II.")

    monkeypatch.setattr(api, "submit_document", submission_must_not_run)

    response = client.post(
        "/api/v1/admin/documents/submit",
        json=valid_submission_payload(),
    )

    assert response.status_code == 410
    detail = response.json()["detail"]
    assert "/api/v1/admin/documents/upload" in detail
    assert "/api/v1/admin/releases/upload" in detail


def test_submission_rejects_client_supplied_uploader_id(client):
    set_identity(role="super_admin")
    payload = valid_submission_payload()
    payload["uploader_id"] = "99999999-2222-4333-8444-555555555555"

    response = client.post(
        "/api/v1/admin/documents/submit",
        json=payload,
    )
    assert response.status_code == 422


def test_submission_rejects_invalid_shared_classification(client, monkeypatch):
    set_identity(role="super_admin")

    def submission_must_not_run(**kwargs):
        pytest.fail("Invalid classification must not be submitted.")

    monkeypatch.setattr(api, "submit_document", submission_must_not_run)

    payload = valid_submission_payload()
    payload["allowed_roles"] = ["soc_analyst"]

    response = client.post(
        "/api/v1/admin/documents/submit",
        json=payload,
    )
    assert response.status_code == 400


def test_submission_rejects_invalid_role_classification(client, monkeypatch):
    set_identity(role="super_admin")

    def submission_must_not_run(**kwargs):
        pytest.fail("Invalid classification must not be submitted.")

    monkeypatch.setattr(api, "submit_document", submission_must_not_run)

    payload = valid_submission_payload()
    payload.update({
        "access_scope": "role",
        "allowed_roles": ["soc_analyst", "security_engineer"],
        "section": "soc_analyst",
    })

    response = client.post(
        "/api/v1/admin/documents/submit",
        json=payload,
    )
    assert response.status_code == 400


def test_submission_rejects_extra_fields(client):
    set_identity(role="super_admin")
    payload = valid_submission_payload()
    payload["approved"] = True

    response = client.post(
        "/api/v1/admin/documents/submit",
        json=payload,
    )
    assert response.status_code == 422


def test_approval_database_url_parser_decodes_credentials():
    encoded_password = quote("test@password&value=123", safe="")
    database_url = (
        f"postgresql://rag_approval_executor:{encoded_password}"
        "@example.pooler.supabase.com:5432/postgres?sslmode=require"
    )

    parameters = approval._parse_database_url(database_url)

    assert parameters["host"] == "example.pooler.supabase.com"
    assert parameters["port"] == 5432
    assert parameters["dbname"] == "postgres"
    assert parameters["user"] == "rag_approval_executor"
    assert parameters["password"] == "test@password&value=123"
    assert parameters["sslmode"] == "require"
    assert parameters["connect_timeout"] == 10


@pytest.mark.parametrize(
    "database_url",
    [
        "mysql://user:password@example.com/database",
        "postgresql://user@example.com/database",
        "postgresql://user:password@example.com/database?sslmode=disable",
        "postgresql://user:password@example.com/database?sslmode=require&connect_timeout=5",
        "postgresql://user:password@example.com/database#fragment",
    ],
)
def test_approval_database_url_parser_rejects_unsafe_urls(database_url):
    with pytest.raises(ValueError):
        approval._parse_database_url(database_url)

# ---------------------------------------------------------------------------
# Super Admin document lifecycle endpoint tests
# ---------------------------------------------------------------------------

def test_admin_list_documents_uses_lifecycle_service(client, monkeypatch):
    set_identity(role="super_admin")
    expected = [{"id": TEST_DOCUMENT_ID, "status": "approved"}]
    monkeypatch.setattr(api, "list_documents", lambda: expected)

    response = client.get("/api/v1/admin/documents")

    assert response.status_code == 200
    assert response.json() == {"documents": expected}


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("soc_analyst", "approved"),
        ("security_engineer", "approved"),
        ("it_operations", "approved"),
        ("super_admin", "pending"),
        ("super_admin", "disabled"),
        ("super_admin", "rejected"),
    ],
)
def test_admin_list_documents_rejects_unauthorized_identity(
    client, monkeypatch, role, status
):
    set_identity(role=role, status=status)

    def must_not_run():
        pytest.fail("Document listing must not run for this identity.")

    monkeypatch.setattr(api, "list_documents", must_not_run)

    response = client.get("/api/v1/admin/documents")

    assert response.status_code == 403


def test_admin_list_documents_rejects_unauthenticated_request(client):
    response = client.get("/api/v1/admin/documents")
    assert response.status_code == 401


def test_admin_list_documents_rejects_invalid_user_uuid(client, monkeypatch):
    set_identity(role="super_admin", user_id="invalid-uuid")

    def must_not_run():
        pytest.fail("Document listing must not run for invalid identity.")

    monkeypatch.setattr(api, "list_documents", must_not_run)

    response = client.get("/api/v1/admin/documents")
    assert response.status_code == 403


def test_admin_document_versions(client, monkeypatch):
    set_identity(role="super_admin")
    expected = [
        {"document_version": 1, "status": "retired"},
        {"document_version": 2, "status": "approved"},
    ]
    received = {}

    def fake_get_versions(document_id):
        received["document_id"] = document_id
        return expected

    monkeypatch.setattr(api, "get_document_versions", fake_get_versions)

    response = client.get(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/versions"
    )

    assert response.status_code == 200
    assert response.json()["versions"] == expected
    assert received["document_id"] == TEST_DOCUMENT_ID


def test_admin_document_versions_rejects_non_admin(client, monkeypatch):
    set_identity(role="soc_analyst")

    def must_not_run(document_id):
        pytest.fail("Version lookup must not run for a non-admin.")

    monkeypatch.setattr(api, "get_document_versions", must_not_run)

    response = client.get(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/versions"
    )

    assert response.status_code == 403


def test_admin_document_versions_rejects_invalid_document_uuid(client):
    set_identity(role="super_admin")

    response = client.get(
        "/api/v1/admin/documents/not-a-uuid/versions"
    )

    assert response.status_code == 422


def test_admin_document_audit_uses_requested_limit(client, monkeypatch):
    set_identity(role="super_admin")
    expected = [{"action": "approved", "actor_id": TEST_USER_ID}]
    received = {}

    def fake_get_audit(limit):
        received["limit"] = limit
        return expected

    monkeypatch.setattr(api, "get_document_audit", fake_get_audit)

    response = client.get(
        "/api/v1/admin/documents/audit?limit=25"
    )

    assert response.status_code == 200
    assert response.json() == {"events": expected}
    assert received["limit"] == 25


def test_admin_document_audit_uses_default_limit(client, monkeypatch):
    set_identity(role="super_admin")
    received = {}

    def fake_get_audit(limit):
        received["limit"] = limit
        return []

    monkeypatch.setattr(api, "get_document_audit", fake_get_audit)

    response = client.get("/api/v1/admin/documents/audit")

    assert response.status_code == 200
    assert received["limit"] == 100


def test_admin_document_audit_rejects_invalid_limit(client, monkeypatch):
    set_identity(role="super_admin")

    def fake_get_audit(limit):
        raise ValueError("Invalid audit limit.")

    monkeypatch.setattr(api, "get_document_audit", fake_get_audit)

    response = client.get(
        "/api/v1/admin/documents/audit?limit=501"
    )

    assert response.status_code == 400


def test_admin_document_audit_rejects_non_integer_limit(client):
    set_identity(role="super_admin")

    response = client.get(
        "/api/v1/admin/documents/audit?limit=invalid"
    )

    assert response.status_code == 422


def test_admin_document_audit_rejects_non_admin(client, monkeypatch):
    set_identity(role="it_operations")

    def must_not_run(limit):
        pytest.fail("Audit lookup must not run for a non-admin.")

    monkeypatch.setattr(api, "get_document_audit", must_not_run)

    response = client.get("/api/v1/admin/documents/audit")

    assert response.status_code == 403


def test_admin_deactivate_uses_verified_actor_identity(client, monkeypatch):
    set_identity(role="super_admin")
    received = {}

    def fake_deactivate(document_id, actor_id):
        received["document_id"] = document_id
        received["actor_id"] = actor_id
        return {
            "document_id": document_id,
            "status": "deactivated",
        }

    monkeypatch.setattr(api, "deactivate_document", fake_deactivate)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/deactivate"
    )

    assert response.status_code == 200
    assert response.json()["status"] == "deactivated"
    assert received["document_id"] == TEST_DOCUMENT_ID
    assert received["actor_id"] == TEST_USER_ID


def test_admin_deactivate_ignores_client_supplied_actor_id(
    client, monkeypatch
):
    set_identity(role="super_admin")
    received = {}

    def fake_deactivate(document_id, actor_id):
        received["document_id"] = document_id
        received["actor_id"] = actor_id
        return {"status": "deactivated"}

    monkeypatch.setattr(api, "deactivate_document", fake_deactivate)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/deactivate",
        json={
            "actor_id": "99999999-2222-4333-8444-555555555555"
        },
    )

    assert response.status_code == 200
    assert received["actor_id"] == TEST_USER_ID


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("soc_analyst", "approved"),
        ("security_engineer", "approved"),
        ("it_operations", "approved"),
        ("super_admin", "pending"),
        ("super_admin", "disabled"),
        ("super_admin", "rejected"),
    ],
)
def test_admin_deactivate_rejects_unauthorized_identity(
    client, monkeypatch, role, status
):
    set_identity(role=role, status=status)

    def must_not_run(document_id, actor_id):
        pytest.fail("Deactivation must not run for this identity.")

    monkeypatch.setattr(api, "deactivate_document", must_not_run)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/deactivate"
    )

    assert response.status_code == 403


def test_admin_deactivate_rejects_invalid_actor_identity(client, monkeypatch):
    set_identity(role="super_admin", user_id="invalid-uuid")

    def must_not_run(document_id, actor_id):
        pytest.fail("Deactivation must not run for invalid identity.")

    monkeypatch.setattr(api, "deactivate_document", must_not_run)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/deactivate"
    )

    assert response.status_code == 403


def test_admin_restore_uses_verified_actor_identity(client, monkeypatch):
    set_identity(role="super_admin")
    received = {}

    def fake_restore(document_id, actor_id):
        received["document_id"] = document_id
        received["actor_id"] = actor_id
        return {
            "document_id": document_id,
            "status": "approved",
        }

    monkeypatch.setattr(api, "restore_document", fake_restore)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/restore"
    )

    assert response.status_code == 200
    assert response.json()["status"] == "approved"
    assert received["document_id"] == TEST_DOCUMENT_ID
    assert received["actor_id"] == TEST_USER_ID


def test_admin_restore_ignores_client_supplied_actor_id(
    client, monkeypatch
):
    set_identity(role="super_admin")
    received = {}

    def fake_restore(document_id, actor_id):
        received["actor_id"] = actor_id
        return {"status": "approved"}

    monkeypatch.setattr(api, "restore_document", fake_restore)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/restore",
        json={
            "actor_id": "99999999-2222-4333-8444-555555555555"
        },
    )

    assert response.status_code == 200
    assert received["actor_id"] == TEST_USER_ID


def test_admin_restore_rejects_non_admin(client, monkeypatch):
    set_identity(role="security_engineer")

    def must_not_run(document_id, actor_id):
        pytest.fail("Restoration must not run for a non-admin.")

    monkeypatch.setattr(api, "restore_document", must_not_run)

    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/restore"
    )

    assert response.status_code == 403


def test_admin_restore_rejects_unauthenticated_request(client):
    response = client.post(
        f"/api/v1/admin/documents/{TEST_DOCUMENT_ID}/restore"
    )

    assert response.status_code == 401


def test_lifecycle_database_error_returns_service_unavailable(
    client, monkeypatch
):
    from src.document_lifecycle import DocumentLifecycleError

    set_identity(role="super_admin")

    def failing_list():
        raise DocumentLifecycleError("Synthetic database failure.")

    monkeypatch.setattr(api, "list_documents", failing_list)

    response = client.get("/api/v1/admin/documents")

    assert response.status_code == 503
    assert "temporarily unavailable" in response.json()["detail"]


@pytest.fixture(autouse=True)
def _reset_api_security_state():
    api.rate_limiter.reset()
    api.reset_readiness_cache()
    yield
    api.rate_limiter.reset()
    api.reset_readiness_cache()


def test_settings_cors_rejects_wildcard_and_non_https_in_production():
    from pydantic import ValidationError

    from src.config import Settings

    for invalid_origin in [
        "*",
        "https://user:pass@app.example.com",
        "https://app.example.com/path",
        "ftp://app.example.com",
        "not-a-url",
    ]:
        with pytest.raises(ValidationError):
            Settings(
                APP_ENV="development",
                DEBUG=True,
                CORS_ALLOWED_ORIGINS=invalid_origin,
            )

    with pytest.raises(ValidationError):
        Settings(
            APP_ENV="production",
            DEBUG=False,
            CORS_ALLOW_ALL=False,
            CORS_ALLOWED_ORIGINS="http://app.example.com",
        )

    prod_settings = Settings(
        APP_ENV="production",
        DEBUG=False,
        CORS_ALLOW_ALL=False,
        CORS_ALLOWED_ORIGINS="https://app.example.com, https://admin.example.com/",
    )
    assert prod_settings.cors_origins == [
        "https://app.example.com",
        "https://admin.example.com",
    ]


def test_cors_blocks_unlisted_origin_and_allows_explicit_origin(monkeypatch):
    from starlette.middleware import Middleware
    from starlette.middleware.cors import CORSMiddleware

    with TestClient(api.app) as default_client:
        untrusted_response = default_client.options(
            "/api/v1/chat",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert untrusted_response.status_code == 400
        assert "access-control-allow-origin" not in untrusted_response.headers
        assert untrusted_response.headers.get("x-content-type-options") == "nosniff"
        assert untrusted_response.headers.get("cache-control") == "no-store"

        untrusted_simple = default_client.post(
            "/api/v1/chat",
            headers={"Origin": "https://evil.example"},
            json={"question": "What is CVE?"},
        )
        assert untrusted_simple.status_code == 401
        assert "access-control-allow-origin" not in untrusted_simple.headers

    original_middleware = list(api.app.user_middleware)
    original_stack = api.app.middleware_stack
    try:
        api.app.user_middleware = [
            Middleware(
                CORSMiddleware,
                allow_origins=["https://app.kryptrion.local"],
                allow_credentials=True,
                allow_methods=["GET", "POST", "OPTIONS"],
                allow_headers=["Authorization", "Content-Type"],
                max_age=600,
            )
            if item.cls is CORSMiddleware
            else item
            for item in original_middleware
        ]
        api.app.middleware_stack = None

        set_identity(role="soc_analyst")
        monkeypatch.setattr(
            api,
            "answer_question",
            lambda **_kwargs: {
                "answer": "CVE identifies publicly disclosed vulnerabilities.",
                "sources": [],
                "retrieved_chunks": 1,
            },
        )

        with TestClient(api.app) as configured_client:
            allowed_preflight = configured_client.options(
                "/api/v1/chat",
                headers={
                    "Origin": "https://app.kryptrion.local",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert allowed_preflight.status_code == 200
            assert (
                allowed_preflight.headers.get("access-control-allow-origin")
                == "https://app.kryptrion.local"
            )
            assert allowed_preflight.headers.get("x-content-type-options") == "nosniff"

            allowed_post = configured_client.post(
                "/api/v1/chat",
                headers={"Origin": "https://app.kryptrion.local"},
                json={"question": "What is CVE?"},
            )
            assert allowed_post.status_code == 200
            assert (
                allowed_post.headers.get("access-control-allow-origin")
                == "https://app.kryptrion.local"
            )
            assert allowed_post.headers.get("x-content-type-options") == "nosniff"
            assert allowed_post.headers.get("cache-control") == "no-store"

            blocked_preflight = configured_client.options(
                "/api/v1/chat",
                headers={
                    "Origin": "https://attacker.example",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert blocked_preflight.status_code == 400
            assert "access-control-allow-origin" not in blocked_preflight.headers
    finally:
        api.app.user_middleware = original_middleware
        api.app.middleware_stack = original_stack


def test_security_response_headers_and_cache_control(client, monkeypatch):
    health_response = client.get("/health")
    assert health_response.status_code == 200
    assert health_response.headers.get("x-content-type-options") == "nosniff"
    assert health_response.headers.get("x-frame-options") == "DENY"
    assert health_response.headers.get("referrer-policy") == "no-referrer"
    assert (
        health_response.headers.get("permissions-policy")
        == "geolocation=(), microphone=(), camera=()"
    )

    unauth_response = client.post(
        "/api/v1/chat",
        json={"question": "What is CVE?"},
    )
    assert unauth_response.status_code == 401
    assert unauth_response.headers.get("x-content-type-options") == "nosniff"
    assert unauth_response.headers.get("cache-control") == "no-store"
    assert unauth_response.headers.get("pragma") == "no-cache"

    set_identity(role="soc_analyst")
    monkeypatch.setattr(
        api,
        "answer_question",
        lambda **_kwargs: {
            "answer": "CVE identifies publicly disclosed vulnerabilities.",
            "sources": [],
            "retrieved_chunks": 1,
        },
    )

    chat_response = client.post(
        "/api/v1/chat",
        json={"question": "What is CVE?"},
    )
    assert chat_response.status_code == 200
    assert chat_response.headers.get("x-content-type-options") == "nosniff"
    assert chat_response.headers.get("cache-control") == "no-store"
    assert chat_response.headers.get("pragma") == "no-cache"


def test_chat_rate_limiting_enforced_per_identity(client, monkeypatch):
    monkeypatch.setattr(api.settings, "RATE_LIMIT_ENABLED", True)
    monkeypatch.setattr(api.settings, "CHAT_RATE_LIMIT_REQUESTS", 2)
    monkeypatch.setattr(api.settings, "CHAT_RATE_LIMIT_WINDOW_SECONDS", 60)
    monkeypatch.setattr(
        api,
        "answer_question",
        lambda **_kwargs: {
            "answer": "Synthetic grounded answer.",
            "sources": [],
            "retrieved_chunks": 1,
        },
    )

    set_identity(role="soc_analyst", user_id="user-rate-limit-1")
    for _ in range(2):
        ok_resp = client.post(
            "/api/v1/chat",
            json={"question": "What is incident containment?"},
        )
        assert ok_resp.status_code == 200

    limited_resp = client.post(
        "/api/v1/chat",
        json={"question": "What is incident containment?"},
    )
    assert limited_resp.status_code == 429
    assert int(limited_resp.headers["retry-after"]) >= 1
    assert limited_resp.headers.get("cache-control") == "no-store"

    # Distinct verified identity keeps its own independent quota.
    set_identity(role="soc_analyst", user_id="user-rate-limit-2")
    other_user_resp = client.post(
        "/api/v1/chat",
        json={"question": "What is incident containment?"},
    )
    assert other_user_resp.status_code == 200


def test_rate_limiter_rejects_boolean_and_invalid_parameters():
    limiter = api._SlidingWindowRateLimiter()
    assert limiter.check("chat:user-1", True, 60) == 60
    assert limiter.check("chat:user-1", False, 60) == 60
    assert limiter.check("chat:user-1", 5, True) == 60
    assert limiter.check("chat:user-1", 5, False) == 60
    assert limiter.check("", 5, 60) == 60
    assert limiter.check("chat:user-1", 0, 60) == 60


def test_admin_rate_limiting_enforced(client, monkeypatch):
    monkeypatch.setattr(api.settings, "RATE_LIMIT_ENABLED", True)
    monkeypatch.setattr(api.settings, "ADMIN_RATE_LIMIT_REQUESTS", 2)
    monkeypatch.setattr(api.settings, "ADMIN_RATE_LIMIT_WINDOW_SECONDS", 60)
    monkeypatch.setattr(api, "list_documents", lambda: [])

    set_identity(
        role="super_admin",
        user_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    )
    assert client.get("/api/v1/admin/documents").status_code == 200
    assert client.get("/api/v1/admin/documents").status_code == 200

    limited = client.get("/api/v1/admin/documents")
    assert limited.status_code == 429
    assert int(limited.headers["retry-after"]) >= 1
    assert limited.headers.get("cache-control") == "no-store"


def test_liveness_and_readiness_endpoints_fail_closed(client, monkeypatch):
    live_response = client.get("/health/live")
    assert live_response.status_code == 200
    assert live_response.json()["status"] == "healthy"

    monkeypatch.setattr(api.settings, "READINESS_CACHE_TTL_SECONDS", 0.0)
    monkeypatch.setattr(api, "_check_auth_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_llm_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_jwks_readiness", lambda _timeout: False)
    monkeypatch.setattr(
        api, "_check_database_readiness", lambda _timeout: True
    )
    monkeypatch.setattr(api, "_check_embedding_readiness", lambda: True)

    degraded = client.get("/health/ready")
    assert degraded.status_code == 503
    degraded_body = degraded.json()
    assert degraded_body["status"] == "not_ready"
    assert degraded_body["checks"] == {
        "auth_config": "ok",
        "llm_config": "ok",
        "jwks": "unavailable",
        "database": "ok",
        "embedding": "ok",
    }
    assert degraded.headers.get("cache-control") == "no-store"

    monkeypatch.setattr(api, "_check_jwks_readiness", lambda _timeout: True)
    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"
    assert ready.json()["checks"] == {
        "auth_config": "ok",
        "llm_config": "ok",
        "jwks": "ok",
        "database": "ok",
        "embedding": "ok",
    }


def test_readiness_caches_and_coalesces_concurrent_requests(
    client, monkeypatch
):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    probe_calls = 0
    probe_lock = threading.Lock()
    entered_probe = threading.Event()
    release_probe = threading.Event()
    now_value = [100.0]
    healthy = [False]

    monkeypatch.setattr(api.time, "monotonic", lambda: now_value[0])
    monkeypatch.setattr(api.settings, "READINESS_CACHE_TTL_SECONDS", 10.0)
    monkeypatch.setattr(api, "_check_auth_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_llm_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_embedding_readiness", lambda: True)
    monkeypatch.setattr(
        api, "_check_database_readiness", lambda _timeout: True
    )

    def counted_jwks(_timeout: float) -> bool:
        with probe_lock:
            nonlocal probe_calls
            probe_calls += 1
        entered_probe.set()
        release_probe.wait(timeout=2.0)
        return healthy[0]

    monkeypatch.setattr(api, "_check_jwks_readiness", counted_jwks)

    with ThreadPoolExecutor(max_workers=4) as pool:
        first = pool.submit(client.get, "/health/ready")
        assert entered_probe.wait(timeout=2.0)
        coalesced = [pool.submit(client.get, "/health/ready") for _ in range(3)]
        release_probe.set()
        responses = [first.result()] + [fut.result() for fut in coalesced]

    assert probe_calls == 1
    assert all(r.status_code == 503 for r in responses)

    # Repeated requests within TTL must reuse cached failure without re-probing.
    now_value[0] = 105.0
    assert client.get("/health/ready").status_code == 503
    assert probe_calls == 1

    # Once TTL expires, recovery succeeds cleanly on next probe.
    healthy[0] = True
    now_value[0] = 111.0
    recovered = client.get("/health/ready")
    assert recovered.status_code == 200
    assert recovered.json()["status"] == "ready"
    assert probe_calls == 2


def test_readiness_database_requires_all_role_readers_and_skips_privileged_urls(
    monkeypatch,
):
    connect_calls = []

    class FakeCursor:
        def __init__(self, corpus_present: bool = True):
            self.corpus_present = corpus_present
            self.queries = []

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            self.queries.append((sql, params))
            if params is None:
                assert sql == "SELECT 1"
            else:
                assert "embedding_model = %s" in sql
                assert params == (api.settings.EMBEDDING_MODEL,)

        def fetchone(self):
            if len(self.queries) == 1:
                return (1,)
            return (self.corpus_present,)

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def cursor(self):
            return FakeCursor()

    def fake_connect(conninfo, connect_timeout=1):
        connect_calls.append((conninfo, connect_timeout))
        return FakeConnection()

    monkeypatch.setattr("psycopg.connect", fake_connect)
    monkeypatch.setattr(
        api.settings,
        "RAG_SOC_READER_DB_URL",
        "postgresql://soc:pw@db.example.com:5432/postgres?sslmode=require",
    )
    monkeypatch.setattr(
        api.settings,
        "RAG_SECURITY_READER_DB_URL",
        "postgresql://sec:pw@db.example.com:5432/postgres?sslmode=require",
    )
    monkeypatch.setattr(
        api.settings,
        "RAG_IT_READER_DB_URL",
        "postgresql://it:pw@db.example.com:5432/postgres?sslmode=require",
    )
    monkeypatch.setattr(api.settings, "RAG_ADMIN_READER_DB_URL", "")
    monkeypatch.setattr(api.settings, "SUPABASE_DB_URL", "")
    monkeypatch.setattr(api.settings, "SUPABASE_APPROVAL_DB_URL", "")

    assert api._check_database_readiness(2.0) is False
    assert connect_calls == []

    monkeypatch.setattr(
        api.settings,
        "RAG_ADMIN_READER_DB_URL",
        "postgresql://admin:pw@db.example.com:5432/postgres?sslmode=require",
    )
    assert api._check_database_readiness(2.0) is True
    assert len(connect_calls) == 1
    assert connect_calls[0][0].startswith("postgresql://soc:")


def test_jwks_readiness_blocks_redirects_and_enforces_production_https(
    monkeypatch,
):
    import urllib.error

    monkeypatch.setattr(api.settings, "APP_ENV", "production")
    monkeypatch.setattr(
        api.settings,
        "SUPABASE_JWKS_URL",
        "http://insecure.example.com/.well-known/jwks.json",
    )
    assert api._check_jwks_readiness(1.0) is False

    monkeypatch.setattr(
        api.settings,
        "SUPABASE_JWKS_URL",
        "https://auth.example.com/.well-known/jwks.json",
    )
    monkeypatch.setattr(
        api.settings,
        "SUPABASE_JWKS_URL",
        "https://user:pass@auth.example.com/.well-known/jwks.json",
    )
    assert api._check_jwks_readiness(1.0) is False

    monkeypatch.setattr(
        api.settings,
        "SUPABASE_JWKS_URL",
        "https://auth.example.com/.well-known/jwks.json",
    )

    class RedirectBlockedOpener:
        def open(self, request, timeout=1.0):
            handler = api._NoRedirectHandler()
            return handler.redirect_request(
                request,
                None,
                302,
                "Found",
                {},
                "http://evil.example/jwks.json",
            )

    monkeypatch.setattr(
        api.urllib.request,
        "build_opener",
        lambda *_handlers: RedirectBlockedOpener(),
    )
    assert api._check_jwks_readiness(1.0) is False


def _make_minimal_pdf(text: str = "KRYPTRION SOC triage guideline page one") -> bytes:
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [5 0 R] /Count 1 >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length "
        + str(len(stream)).encode("ascii")
        + b" >>\nstream\n"
        + stream
        + b"\nendstream",
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> /MediaBox [0 0 612 792] /Contents 4 0 R >>",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for idx, body in enumerate(objs, start=1):
        offsets.append(len(buf))
        buf.extend(f"{idx} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets[1:]:
        buf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


def test_admin_pdf_upload_multipart_and_json_routes(client, monkeypatch):
    import base64
    from src.submission import DuplicateDocumentError

    class _StubEmb:
        model_name = "sentence-transformers/all-MiniLM-L6-v2"

        def embed_documents(self, texts):
            return [[0.02] * 384 for _ in texts]

    monkeypatch.setattr("src.submission.get_embedding_model", lambda: _StubEmb())
    monkeypatch.setattr(
        api,
        "check_duplicate_document",
        lambda **_kw: {"duplicate": False},
    )

    recorded_stage: list[dict] = []

    def fake_stage(**kwargs):
        recorded_stage.append(kwargs)
        return {
            "document_id": "11111111-1111-1111-1111-111111111111",
            "document_version": 1,
            "source": kwargs["source"],
            "status": "draft",
            "chunks_staged": len(kwargs["chunks"]),
        }

    monkeypatch.setattr(api, "stage_pdf_draft", fake_stage)

    pdf_bytes = _make_minimal_pdf("SOC alert validation step one")

    # Unauthenticated request denied.
    api.app.dependency_overrides.clear()
    unauth = client.post(
        "/api/v1/admin/documents/upload",
        json={
            "filename": "soc.pdf",
            "pdf_base64": base64.b64encode(pdf_bytes).decode("ascii"),
            "group_key": "soc_analyst",
        },
    )
    assert unauth.status_code == 401

    # Non-super-admin denied.
    set_identity(role="soc_analyst")
    forbidden = client.post(
        "/api/v1/admin/documents/upload",
        json={
            "filename": "soc.pdf",
            "pdf_base64": base64.b64encode(pdf_bytes).decode("ascii"),
            "group_key": "soc_analyst",
        },
    )
    assert forbidden.status_code == 403

    # Super Admin multipart upload succeeds & binds identity user_id, staying draft.
    set_identity(
        user_id="99999999-9999-9999-9999-999999999999",
        role="super_admin",
    )
    mp_resp = client.post(
        "/api/v1/admin/documents/upload",
        data={"group_key": "soc_analyst"},
        files={"file": ("soc_manual.pdf", pdf_bytes, "application/pdf")},
    )
    assert mp_resp.status_code == 200
    assert mp_resp.json()["status"] == "draft"
    assert recorded_stage[-1]["uploader_id"] == "99999999-9999-9999-9999-999999999999"

    # Bad PDF signature rejected with 400.
    bad_pdf = client.post(
        "/api/v1/admin/documents/upload",
        data={"group_key": "soc_analyst"},
        files={"file": ("bad.pdf", b"not-a-pdf", "application/pdf")},
    )
    assert bad_pdf.status_code == 400

    # Duplicate hash rejected with 409 Conflict.
    monkeypatch.setattr(
        api,
        "check_duplicate_document",
        lambda **_kw: {"duplicate": True, "reason": "duplicate_file_sha256"},
    )
    dup_resp = client.post(
        "/api/v1/admin/documents/upload",
        json={
            "filename": "soc_manual.pdf",
            "pdf_base64": base64.b64encode(pdf_bytes).decode("ascii"),
            "group_key": "soc_analyst",
        },
    )
    assert dup_resp.status_code == 409

    def raise_dup(**_kw):
        raise DuplicateDocumentError("dup")

    monkeypatch.setattr(
        api,
        "check_duplicate_document",
        lambda **_kw: {"duplicate": False},
    )
    monkeypatch.setattr(api, "stage_pdf_draft", raise_dup)
    dup_db_resp = client.post(
        "/api/v1/admin/documents/upload",
        json={
            "filename": "soc_manual.pdf",
            "pdf_base64": base64.b64encode(pdf_bytes).decode("ascii"),
            "group_key": "soc_analyst",
        },
    )
    assert dup_db_resp.status_code == 409


def test_admin_release_upload_validate_and_publish_routes(client, monkeypatch):
    import base64
    from src.document_lifecycle import DocumentLifecycleError

    class _StubEmb:
        model_name = "sentence-transformers/all-MiniLM-L6-v2"

        def embed_documents(self, texts):
            return [[0.03] * 384 for _ in texts]

    monkeypatch.setattr("src.submission.get_embedding_model", lambda: _StubEmb())
    monkeypatch.setattr(
        api,
        "check_duplicate_document",
        lambda **_kw: {"duplicate": False},
    )

    doc_id = "11111111-1111-1111-1111-111111111111"
    release_id = "22222222-2222-2222-2222-222222222222"
    admin_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

    monkeypatch.setattr(
        api,
        "stage_five_group_release",
        lambda **kwargs: {
            "release_id": release_id,
            "release_name": kwargs["release_name"],
            "release_type": kwargs["release_type"],
            "status": "draft",
            "group_count": len(kwargs["items"]),
        },
    )
    monkeypatch.setattr(
        api,
        "validate_staged_document",
        lambda **kwargs: {"document_id": kwargs["document_id"], "status": "validated", "actor": kwargs["actor_id"]},
    )
    monkeypatch.setattr(
        api,
        "publish_document",
        lambda **kwargs: {"document_id": kwargs["document_id"], "status": "published", "actor": kwargs["actor_id"]},
    )
    monkeypatch.setattr(
        api,
        "validate_release",
        lambda **kwargs: {"release_id": kwargs["release_id"], "status": "validated", "actor": kwargs["actor_id"]},
    )
    monkeypatch.setattr(
        api,
        "publish_release",
        lambda **kwargs: {"release_id": kwargs["release_id"], "status": "published", "actor": kwargs["actor_id"]},
    )
    monkeypatch.setattr(
        api,
        "list_releases",
        lambda: [{"release_id": release_id, "status": "published"}],
    )
    monkeypatch.setattr(
        api,
        "get_release",
        lambda **kwargs: {"release_id": kwargs["release_id"], "items": []},
    )

    groups_payload = {
        group_key: {
            "filename": f"{group_key}.pdf",
            "pdf_base64": base64.b64encode(
                _make_minimal_pdf(f"Knowledge content for {group_key}")
            ).decode("ascii"),
        }
        for group_key in (
            "shared",
            "soc_analyst",
            "security_engineer",
            "it_operations",
            "super_admin",
        )
    }

    set_identity(role="security_engineer")
    assert (
        client.post(
            "/api/v1/admin/releases/upload",
            json={"release_name": "rel-1", "mode": "five_group_pdfs", "groups": groups_payload},
        ).status_code
        == 403
    )
    assert client.post(f"/api/v1/admin/documents/{doc_id}/publish").status_code == 403
    assert client.post(f"/api/v1/admin/releases/{release_id}/publish").status_code == 403
    assert client.get("/api/v1/admin/releases").status_code == 403

    set_identity(user_id=admin_id, role="super_admin")
    rel_up = client.post(
        "/api/v1/admin/releases/upload",
        json={"release_name": "rel-1", "mode": "five_group_pdfs", "groups": groups_payload},
    )
    assert rel_up.status_code == 200
    assert rel_up.json()["status"] == "draft"
    assert rel_up.json()["group_count"] == 5

    # Missing group rejects release upload cleanly.
    incomplete_groups = {k: v for k, v in groups_payload.items() if k != "super_admin"}
    bad_rel = client.post(
        "/api/v1/admin/releases/upload",
        json={"release_name": "rel-bad", "mode": "five_group_pdfs", "groups": incomplete_groups},
    )
    assert bad_rel.status_code == 400

    assert client.post(f"/api/v1/admin/documents/{doc_id}/validate").json()["status"] == "validated"
    pub_doc = client.post(
        f"/api/v1/admin/documents/{doc_id}/publish",
        json={"remarks": "Verified ready"},
    )
    assert pub_doc.status_code == 200
    assert pub_doc.json()["actor"] == admin_id

    assert client.post(f"/api/v1/admin/releases/{release_id}/validate").json()["status"] == "validated"
    assert (
        client.post(
            f"/api/v1/admin/releases/{release_id}/publish",
            json={"remarks": "Go live"},
        ).json()["status"]
        == "published"
    )
    assert len(client.get("/api/v1/admin/releases").json()["releases"]) == 1
    assert client.get(f"/api/v1/admin/releases/{release_id}").json()["release_id"] == release_id

    monkeypatch.setattr(
        api,
        "publish_release",
        lambda **_kw: (_ for _ in ()).throw(DocumentLifecycleError("db failure")),
    )
    assert client.post(f"/api/v1/admin/releases/{release_id}/publish").status_code == 503

    from src.document_lifecycle import LifecycleNotFoundError, LifecycleStateError

    monkeypatch.setattr(
        api,
        "publish_release",
        lambda **_kw: (_ for _ in ()).throw(LifecycleNotFoundError("not found")),
    )
    assert client.post(f"/api/v1/admin/releases/{release_id}/publish").status_code == 404

    monkeypatch.setattr(
        api,
        "publish_document",
        lambda **_kw: (_ for _ in ()).throw(LifecycleStateError("five-group release")),
    )
    assert client.post(f"/api/v1/admin/documents/{doc_id}/publish").status_code == 400

    # Unsupported charset on multipart text part cleanly returns 400 (never 500 LookupError).
    boundary = "----KryptrionBoundary"
    malformed_charset_body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="group_key"\r\n'
        "Content-Type: text/plain; charset=invalid_charset_name\r\n\r\n"
        "soc_analyst\r\n"
        f"--{boundary}--\r\n"
    ).encode("ascii")
    bad_charset_resp = client.post(
        "/api/v1/admin/documents/upload",
        content=malformed_charset_body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    assert bad_charset_resp.status_code == 400


def test_admin_pdf_and_release_uploads_run_in_threadpool_and_propagate_errors(
    client, monkeypatch
):
    import threading

    class _StubEmb:
        model_name = "sentence-transformers/all-MiniLM-L6-v2"

        def embed_documents(self, texts):
            return [[0.04] * 384 for _ in texts]

    monkeypatch.setattr("src.submission.get_embedding_model", lambda: _StubEmb())
    monkeypatch.setattr(
        api,
        "check_duplicate_document",
        lambda **_kw: {"duplicate": False},
    )

    recorded_targets: list[str] = []
    worker_thread_ids: list[int] = []
    real_run_in_threadpool = api.run_in_threadpool

    async def spy_run_in_threadpool(func, *args, **kwargs):
        recorded_targets.append(func.__name__)

        def wrapped(*inner_args, **inner_kwargs):
            worker_thread_ids.append(threading.get_ident())
            return func(*inner_args, **inner_kwargs)

        return await real_run_in_threadpool(wrapped, *args, **kwargs)

    monkeypatch.setattr(api, "run_in_threadpool", spy_run_in_threadpool)
    monkeypatch.setattr(
        api,
        "stage_pdf_draft",
        lambda **kwargs: {
            "document_id": "11111111-1111-1111-1111-111111111111",
            "document_version": 1,
            "source": kwargs["source"],
            "status": "draft",
            "chunks_staged": len(kwargs["chunks"]),
        },
    )
    monkeypatch.setattr(
        api,
        "stage_five_group_release",
        lambda **kwargs: {
            "release_id": "22222222-2222-2222-2222-222222222222",
            "release_name": kwargs["release_name"],
            "release_type": kwargs["release_type"],
            "status": "draft",
            "group_count": len(kwargs["items"]),
        },
    )

    set_identity(role="super_admin")
    pdf_bytes = _make_minimal_pdf("Threadpool single PDF guidance")

    single_resp = client.post(
        "/api/v1/admin/documents/upload",
        data={"group_key": "soc_analyst"},
        files={"file": ("soc.pdf", pdf_bytes, "application/pdf")},
    )
    assert single_resp.status_code == 200
    assert recorded_targets[-1] == "_handle_single_pdf_upload_sync"

    release_resp = client.post(
        "/api/v1/admin/releases/upload",
        data={"release_name": "tp-release", "mode": "five_group_pdfs"},
        files={
            group: (f"{group}.pdf", _make_minimal_pdf(f"{group} text"), "application/pdf")
            for group in (
                "shared",
                "soc_analyst",
                "security_engineer",
                "it_operations",
                "super_admin",
            )
        },
    )
    assert release_resp.status_code == 200
    assert recorded_targets[-1] == "_handle_five_group_release_upload_sync"
    assert len(worker_thread_ids) == 2

    from src.submission import DuplicateDocumentError

    monkeypatch.setattr(
        api,
        "stage_pdf_draft",
        lambda **_kw: (_ for _ in ()).throw(DuplicateDocumentError("dup")),
    )
    err_resp = client.post(
        "/api/v1/admin/documents/upload",
        data={"group_key": "soc_analyst"},
        files={"file": ("soc2.pdf", pdf_bytes, "application/pdf")},
    )
    assert err_resp.status_code == 409


def test_admin_release_multipart_document_types(client, monkeypatch):
    class _StubEmb:
        model_name = "sentence-transformers/all-MiniLM-L6-v2"

        def embed_documents(self, texts):
            return [[0.05] * 384 for _ in texts]

    monkeypatch.setattr("src.submission.get_embedding_model", lambda: _StubEmb())
    monkeypatch.setattr(
        api,
        "check_duplicate_document",
        lambda **_kw: {"duplicate": False},
    )

    captured_releases: list[dict] = []
    monkeypatch.setattr(
        api,
        "stage_five_group_release",
        lambda **kwargs: (
            captured_releases.append(kwargs)
            or {
                "release_id": "33333333-3333-3333-3333-333333333333",
                "release_name": kwargs["release_name"],
                "release_type": kwargs["release_type"],
                "status": "draft",
                "group_count": len(kwargs["items"]),
            }
        ),
    )

    set_identity(role="super_admin")
    five_files = {
        group: (
            f"{group}.pdf",
            _make_minimal_pdf(f"Multipart doc type test for {group}"),
            "application/pdf",
        )
        for group in (
            "shared",
            "soc_analyst",
            "security_engineer",
            "it_operations",
            "super_admin",
        )
    }

    # Five-group multipart with per-group document types.
    resp = client.post(
        "/api/v1/admin/releases/upload",
        data={
            "release_name": "mp-custom-types",
            "mode": "five_group_pdfs",
            "shared_document_type": "governance_standard",
            "soc_analyst_document_type": "soc_playbook",
            "it_operations_document_type": "runbook",
        },
        files=five_files,
    )
    assert resp.status_code == 200
    by_group = {item["group_key"]: item for item in captured_releases[-1]["items"]}
    assert by_group["shared"]["document_type"] == "governance_standard"
    assert by_group["soc_analyst"]["document_type"] == "soc_playbook"
    assert by_group["security_engineer"]["document_type"] == "procedure"
    assert by_group["it_operations"]["document_type"] == "runbook"
    assert by_group["super_admin"]["document_type"] == "procedure"

    # Combined multipart mode supports shared_document_type & role_document_type.
    combined_role_pdf = _make_minimal_pdf(
        "[ROLE_SECTION_START: soc_analyst]\nSOC section\n[ROLE_SECTION_END: soc_analyst]\n"
        "[ROLE_SECTION_START: security_engineer]\nSecEng section\n[ROLE_SECTION_END: security_engineer]\n"
        "[ROLE_SECTION_START: it_operations]\nIT Ops section\n[ROLE_SECTION_END: it_operations]\n"
        "[ROLE_SECTION_START: super_admin]\nAdmin section\n[ROLE_SECTION_END: super_admin]"
    )
    comb_resp = client.post(
        "/api/v1/admin/releases/upload",
        data={
            "release_name": "mp-combined-types",
            "mode": "combined_role_pdf",
            "shared_document_type": "corporate_policy",
            "role_document_type": "role_sop",
        },
        files={
            "shared_file": ("shared_comb.pdf", _make_minimal_pdf("Shared body"), "application/pdf"),
            "role_file": ("roles_comb.pdf", combined_role_pdf, "application/pdf"),
        },
    )
    assert comb_resp.status_code == 200
    comb_by_group = {item["group_key"]: item for item in captured_releases[-1]["items"]}
    assert comb_by_group["shared"]["document_type"] == "corporate_policy"
    for role_group in ("soc_analyst", "security_engineer", "it_operations", "super_admin"):
        assert comb_by_group[role_group]["document_type"] == "role_sop"

    # Sending role_document_type in five_group_pdfs mode is rejected cleanly (400).
    bad_mode_field = client.post(
        "/api/v1/admin/releases/upload",
        data={
            "release_name": "mp-bad-field",
            "mode": "five_group_pdfs",
            "role_document_type": "role_sop",
        },
        files=five_files,
    )
    assert bad_mode_field.status_code == 400


def test_head_probes_and_nonblocking_embedding_readiness(client, monkeypatch):
    monkeypatch.setattr(api.settings, "READINESS_CACHE_TTL_SECONDS", 0.0)
    monkeypatch.setattr(api, "_check_auth_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_llm_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_jwks_readiness", lambda _timeout: True)
    monkeypatch.setattr(api, "_check_database_readiness", lambda _timeout: True)
    monkeypatch.setattr(api, "_check_knowledge_base_readiness", lambda _timeout: True)

    def _fail_if_loaded():
        raise AssertionError("Readiness must not synchronously load the embedding model.")

    monkeypatch.setattr("src.embeddings.get_embedding_model", _fail_if_loaded)

    for path in ("/", "/health", "/health/live", "/health/ready", "/ready", "/health/knowledge-base"):
        resp = client.head(path)
        assert resp.status_code == 200, path


def test_gemini_readiness_checks_without_external_calls(client, monkeypatch):
    monkeypatch.setattr(api.settings, "READINESS_CACHE_TTL_SECONDS", 0.0)
    monkeypatch.setattr(api, "_check_auth_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_llm_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_jwks_readiness", lambda _timeout: True)
    monkeypatch.setattr(api, "_check_database_readiness", lambda _timeout: True)
    monkeypatch.setattr(api.settings, "EMBEDDING_PROVIDER", "gemini")
    monkeypatch.setattr(api.settings, "EMBEDDING_MODEL", "gemini-embedding-2")
    monkeypatch.setattr(api.settings, "EMBEDDING_DIMENSIONS", 384)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    monkeypatch.setattr(api.settings, "GEMINI_API_KEY", "")
    not_ready = client.get("/health/ready")
    assert not_ready.status_code == 503
    assert not_ready.json()["checks"]["embedding"] == "unavailable"

    monkeypatch.setattr(api.settings, "GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setattr(api, "_check_knowledge_base_readiness", lambda _timeout: False)
    ready_pre_publish = client.get("/health/ready")
    assert ready_pre_publish.status_code == 200
    assert ready_pre_publish.json()["checks"]["embedding"] == "ok"
    assert ready_pre_publish.json()["knowledge_base"] == "not_ready"

    kb_pre_publish = client.get("/health/knowledge-base")
    assert kb_pre_publish.status_code == 503
    assert kb_pre_publish.json()["status"] == "not_ready"
    assert kb_pre_publish.json()["checks"]["knowledge_base"] == "unavailable"

    monkeypatch.setattr(api, "_check_knowledge_base_readiness", lambda _timeout: True)
    ready_post_publish = client.get("/health/ready")
    assert ready_post_publish.status_code == 200
    assert ready_post_publish.json()["knowledge_base"] == "ready"

    kb_post_publish = client.get("/health/knowledge-base")
    assert kb_post_publish.status_code == 200
    assert kb_post_publish.json()["status"] == "ready"
    assert kb_post_publish.json()["embedding_model"] == "gemini-embedding-2"
    assert kb_post_publish.json()["embedding_dimensions"] == 384
    assert kb_post_publish.json()["checks"] == {
        "database": "ok",
        "embedding": "ok",
        "knowledge_base": "ok",
    }

    # Missing Google GenAI SDK fails embedding readiness
    orig_find_spec = api.importlib.util.find_spec
    monkeypatch.setattr(
        api.importlib.util,
        "find_spec",
        lambda name: None if name == "google.genai" else orig_find_spec(name),
    )
    missing_sdk = client.get("/health/ready")
    assert missing_sdk.status_code == 503
    assert missing_sdk.json()["checks"]["embedding"] == "unavailable"
    assert client.get("/health/knowledge-base").status_code == 503


def test_database_and_knowledge_base_readiness_separation(monkeypatch):
    class _DualProbeCursor:
        def __init__(self, corpus_present: bool):
            self.corpus_present = corpus_present
            self.queries = []

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            self.queries.append((sql, params))

        def fetchone(self):
            sql, _params = self.queries[-1]
            if sql == "SELECT 1":
                return (1,)
            return (self.corpus_present,)

    class _DualProbeConn:
        def __init__(self, corpus_present: bool):
            self.corpus_present = corpus_present

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def cursor(self):
            return _DualProbeCursor(self.corpus_present)

    for attr in (
        "RAG_SOC_READER_DB_URL",
        "RAG_SECURITY_READER_DB_URL",
        "RAG_IT_READER_DB_URL",
        "RAG_ADMIN_READER_DB_URL",
    ):
        monkeypatch.setattr(
            api.settings,
            attr,
            "postgresql://reader:pw@db.example.com:5432/postgres?sslmode=require",
        )
    monkeypatch.setattr(api.settings, "EMBEDDING_MODEL", "gemini-embedding-2")
    monkeypatch.setattr(api.settings, "EMBEDDING_DIMENSIONS", 384)

    # Pre-publication: DB connectivity succeeds even with 0 active Gemini chunks,
    # while knowledge-base readiness reports False.
    monkeypatch.setattr("psycopg.connect", lambda *_a, **_kw: _DualProbeConn(False))
    assert api._check_database_readiness(2.0) is True
    assert api._check_knowledge_base_readiness(2.0) is False

    # Post-publication: knowledge-base readiness returns True.
    monkeypatch.setattr("psycopg.connect", lambda *_a, **_kw: _DualProbeConn(True))
    assert api._check_knowledge_base_readiness(2.0) is True

    # Database unavailable: both fail closed.
    def _db_down(*_a, **_kw):
        raise ConnectionError("db down")

    monkeypatch.setattr("psycopg.connect", _db_down)
    assert api._check_database_readiness(2.0) is False
    assert api._check_knowledge_base_readiness(2.0) is False


def test_chat_returns_503_when_active_gemini_knowledge_base_is_empty(client, monkeypatch):
    from src.vector_store import SupabaseVectorStore

    class _EmptyCorpusConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            class _Res:
                def __init__(self, one):
                    self._one = one

                def fetchall(self):
                    return []

                def fetchone(self):
                    return self._one

            if "EXISTS" in sql:
                return _Res((False,))
            return _Res(None)

    class _FakeEmbeddings:
        def embed_query(self, _text):
            return [0.1] * 384

    for attr in (
        "RAG_SOC_READER_DB_URL",
        "RAG_SECURITY_READER_DB_URL",
        "RAG_IT_READER_DB_URL",
        "RAG_ADMIN_READER_DB_URL",
    ):
        monkeypatch.setattr(
            api.settings,
            attr,
            "postgresql://reader:pw@db.example.com:5432/postgres?sslmode=require",
        )
    monkeypatch.setattr(api.settings, "EMBEDDING_PROVIDER", "gemini")
    monkeypatch.setattr(api.settings, "EMBEDDING_MODEL", "gemini-embedding-2")
    monkeypatch.setattr(api.settings, "EMBEDDING_DIMENSIONS", 384)
    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr("src.vector_store.register_vector", lambda _conn: None)
    monkeypatch.setattr("psycopg.connect", lambda **_kw: _EmptyCorpusConn())

    set_identity(role="soc_analyst", status="approved")
    resp = client.post(
        "/api/v1/chat",
        json={"question": "What are SOC containment procedures?"},
    )
    assert resp.status_code == 503
    assert "temporarily unavailable" in resp.json()["detail"].lower()


@pytest.mark.parametrize(
    "role_name",
    ["soc_analyst", "security_engineer", "it_operations", "super_admin"],
)
def test_chat_gemini_all_four_roles_with_mocked_services(client, monkeypatch, role_name):
    from src import rag_pipeline

    class _FakeRoleConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            class _Res:
                def __init__(self, rows):
                    self._rows = rows

                def fetchall(self):
                    return self._rows

                def fetchone(self):
                    return (True,)

            if "SET search_path" in sql:
                return _Res([])
            assert "AND embedding_model = %s" in sql
            assert params[1] == role_name
            assert params[2] == "gemini-embedding-2"
            row = (
                f"Authoritative {role_name} runbook guidance for containment.",
                f"role_{role_name}.pdf",
                1,
                0,
                "role",
                [role_name],
                "approved",
                True,
                "c" * 64,
                "gemini-embedding-2",
                {"embedding_dimensions": 384},
                0.15,
            )
            return _Res([row])

    class _FakeEmbeddings:
        def embed_query(self, _text):
            return [0.1] * 384

    class _FakeLLMResponse:
        content = f"Grounded answer for {role_name} from [Source 1]."

    class _FakeLLM:
        def invoke(self, _messages):
            return _FakeLLMResponse()

    for attr in (
        "RAG_SOC_READER_DB_URL",
        "RAG_SECURITY_READER_DB_URL",
        "RAG_IT_READER_DB_URL",
        "RAG_ADMIN_READER_DB_URL",
    ):
        monkeypatch.setattr(
            api.settings,
            attr,
            "postgresql://reader:pw@db.example.com:5432/postgres?sslmode=require",
        )
    monkeypatch.setattr(api.settings, "EMBEDDING_PROVIDER", "gemini")
    monkeypatch.setattr(api.settings, "EMBEDDING_MODEL", "gemini-embedding-2")
    monkeypatch.setattr(api.settings, "EMBEDDING_DIMENSIONS", 384)
    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr("src.vector_store.register_vector", lambda _conn: None)
    monkeypatch.setattr("psycopg.connect", lambda **_kw: _FakeRoleConn())
    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _FakeLLM())

    set_identity(role=role_name, status="approved", user_id=f"user-{role_name}")
    resp = client.post(
        "/api/v1/chat",
        json={"question": "What are the containment steps?"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["retrieved_chunks"] == 1
    assert body["sources"][0]["source"] == f"role_{role_name}.pdf"


def test_knowledge_base_readiness_resolves_extensions_vector_dims(client, monkeypatch):
    class _SearchPathCursor:
        def __init__(self):
            self.has_extensions_in_search_path = False
            self.last_result = None

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            if sql == "SELECT 1":
                self.last_result = (1,)
                return
            if "SET search_path" in sql and "extensions" in sql:
                self.has_extensions_in_search_path = True
                self.last_result = None
                return
            if "vector_dims(" in sql and "extensions.vector_dims(" not in sql and not self.has_extensions_in_search_path:
                raise RuntimeError("function vector_dims(extensions.vector) does not exist")
            assert params == ("gemini-embedding-2", 384)
            self.last_result = (True,)

        def fetchone(self):
            return self.last_result

    class _SearchPathConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def cursor(self):
            return _SearchPathCursor()

    monkeypatch.setattr(api.settings, "READINESS_CACHE_TTL_SECONDS", 0.0)
    monkeypatch.setattr(api, "_check_auth_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_llm_config_readiness", lambda: True)
    monkeypatch.setattr(api, "_check_jwks_readiness", lambda _timeout: True)
    for attr in (
        "RAG_SOC_READER_DB_URL",
        "RAG_SECURITY_READER_DB_URL",
        "RAG_IT_READER_DB_URL",
        "RAG_ADMIN_READER_DB_URL",
    ):
        monkeypatch.setattr(
            api.settings,
            attr,
            "postgresql://reader:pw@db.example.com:5432/postgres?sslmode=require",
        )
    monkeypatch.setattr(api.settings, "EMBEDDING_PROVIDER", "gemini")
    monkeypatch.setattr(api.settings, "EMBEDDING_MODEL", "gemini-embedding-2")
    monkeypatch.setattr(api.settings, "EMBEDDING_DIMENSIONS", 384)
    monkeypatch.setattr(api.settings, "GEMINI_API_KEY", "test-gemini-key")
    monkeypatch.setattr("psycopg.connect", lambda *_a, **_kw: _SearchPathConn())

    assert api._check_knowledge_base_readiness(2.0) is True

    ready_resp = client.get("/health/ready")
    assert ready_resp.status_code == 200
    assert ready_resp.json()["knowledge_base"] == "ready"

    kb_resp = client.get("/health/knowledge-base")
    assert kb_resp.status_code == 200
    assert kb_resp.json()["status"] == "ready"
    assert kb_resp.json()["embedding_model"] == "gemini-embedding-2"
    assert kb_resp.json()["embedding_dimensions"] == 384
    assert kb_resp.json()["checks"] == {
        "database": "ok",
        "embedding": "ok",
        "knowledge_base": "ok",
    }


def _configure_chat_test_settings(monkeypatch):
    for attr in (
        "RAG_SOC_READER_DB_URL",
        "RAG_SECURITY_READER_DB_URL",
        "RAG_IT_READER_DB_URL",
        "RAG_ADMIN_READER_DB_URL",
    ):
        monkeypatch.setattr(
            api.settings,
            attr,
            "postgresql://reader:pw@db.example.com:5432/postgres?sslmode=require",
        )
    monkeypatch.setattr(api.settings, "EMBEDDING_PROVIDER", "gemini")
    monkeypatch.setattr(api.settings, "EMBEDDING_MODEL", "gemini-embedding-2")
    monkeypatch.setattr(api.settings, "EMBEDDING_DIMENSIONS", 384)


def test_chat_logs_sanitized_gemini_embedding_failure(client, monkeypatch, caplog):
    class _FakeGeminiError(Exception):
        def __init__(self):
            super().__init__("API error with GEMINI_SECRET_999 for query")
            self.code = 403

    class _FailingEmbeddings:
        def embed_query(self, _text):
            raise _FakeGeminiError()

    _configure_chat_test_settings(monkeypatch)
    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FailingEmbeddings())

    set_identity(role="soc_analyst", status="approved", user_id="user-gem-err")
    with caplog.at_level("ERROR"):
        resp = client.post(
            "/api/v1/chat",
            json={"question": "SECRET_USER_QUESTION_TOKEN check?"},
        )

    assert resp.status_code == 503
    assert resp.json() == {"detail": "The RAG service is temporarily unavailable."}
    assert "stage=embedding_query" in caplog.text
    assert "root_error=_FakeGeminiError" in caplog.text
    assert "status_code=403" in caplog.text
    assert "GEMINI_SECRET_999" not in caplog.text
    assert "SECRET_USER_QUESTION_TOKEN" not in caplog.text


def test_chat_logs_sanitized_role_db_connection_failure(client, monkeypatch, caplog):
    class _FakeEmbeddings:
        def embed_query(self, _text):
            return [0.1] * 384

    class _FakeDbAuthError(Exception):
        def __init__(self):
            super().__init__(
                "password authentication failed for postgresql://sec:DbSecretPw@db.host/db"
            )
            self.sqlstate = "28P01"

    _configure_chat_test_settings(monkeypatch)
    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr(
        "psycopg.connect",
        lambda **_kw: (_ for _ in ()).throw(_FakeDbAuthError()),
    )

    set_identity(role="security_engineer", status="approved", user_id="user-db-err")
    with caplog.at_level("ERROR"):
        resp = client.post(
            "/api/v1/chat",
            json={"question": "SECRET_SEC_QUESTION architecture?"},
        )

    assert resp.status_code == 503
    assert resp.json() == {"detail": "The RAG service is temporarily unavailable."}
    assert "stage=db_connect" in caplog.text
    assert "root_error=_FakeDbAuthError" in caplog.text
    assert "sqlstate=28P01" in caplog.text
    assert "DbSecretPw" not in caplog.text
    assert "postgresql://" not in caplog.text
    assert "SECRET_SEC_QUESTION" not in caplog.text


def test_chat_logs_sanitized_empty_knowledge_base_stage(client, monkeypatch, caplog):
    class _FakeEmbeddings:
        def embed_query(self, _text):
            return [0.1] * 384

    class _EmptyRes:
        def __init__(self, one=None):
            self._one = one

        def fetchall(self):
            return []

        def fetchone(self):
            return self._one

    class _EmptyConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            if "EXISTS" in sql:
                return _EmptyRes((False,))
            return _EmptyRes()

    _configure_chat_test_settings(monkeypatch)
    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr("src.vector_store.register_vector", lambda _conn: None)
    monkeypatch.setattr("psycopg.connect", lambda **_kw: _EmptyConn())

    set_identity(role="it_operations", status="approved", user_id="user-empty-kb")
    with caplog.at_level("ERROR"):
        resp = client.post(
            "/api/v1/chat",
            json={"question": "SECRET_IT_QUESTION backup?"},
        )

    assert resp.status_code == 503
    assert resp.json() == {"detail": "The RAG service is temporarily unavailable."}
    assert "stage=knowledge_base_not_ready" in caplog.text
    assert "root_error=KnowledgeBaseNotReadyError" in caplog.text
    assert "SECRET_IT_QUESTION" not in caplog.text


def test_chat_logs_sanitized_groq_llm_failure(client, monkeypatch, caplog):
    from src import rag_pipeline

    class _FakeEmbeddings:
        def embed_query(self, _text):
            return [0.1] * 384

    class _RoleConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            class _Res:
                def __init__(self, rows):
                    self._rows = rows

                def fetchall(self):
                    return self._rows

                def fetchone(self):
                    return (True,)

            if "SET search_path" in sql:
                return _Res([])
            row = (
                "RESTRICTED_CHUNK_SECRET_BODY containment steps runbook.",
                "role_super_admin.pdf",
                1,
                0,
                "role",
                ["super_admin"],
                "approved",
                True,
                "d" * 64,
                "gemini-embedding-2",
                {"embedding_dimensions": 384},
                0.1,
            )
            return _Res([row])

    class _FakeGroqError(Exception):
        def __init__(self):
            super().__init__("Groq failure GROQ_SECRET_XYZ on prompt")
            self.status_code = 429

    class _FailingLLM:
        def invoke(self, _messages):
            raise _FakeGroqError()

    _configure_chat_test_settings(monkeypatch)
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_LLM_BACKUP_ENABLED", False)
    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr("src.vector_store.register_vector", lambda _conn: None)
    monkeypatch.setattr("psycopg.connect", lambda **_kw: _RoleConn())
    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _FailingLLM())

    set_identity(role="super_admin", status="approved", user_id="user-groq-err")
    with caplog.at_level("ERROR"):
        resp = client.post(
            "/api/v1/chat",
            json={"question": "What are the containment steps?"},
        )

    assert resp.status_code == 503
    assert resp.json() == {"detail": "The RAG service is temporarily unavailable."}
    assert "stage=llm_invoke" in caplog.text
    assert "root_error=_FakeGroqError" in caplog.text
    assert "status_code=429" in caplog.text
    assert "GROQ_SECRET_XYZ" not in caplog.text
    assert "RESTRICTED_CHUNK_SECRET_BODY" not in caplog.text
    assert "containment steps" not in caplog.text


@pytest.mark.parametrize("role_name", SHARED_ROLES)
def test_chat_uses_gemini_backup_on_groq_429_for_all_roles_preserving_isolation(
    client, monkeypatch, caplog, role_name
):
    from src import rag_pipeline

    class _FakeEmbeddings:
        def embed_query(self, _text):
            return [0.1] * 384

    class _RoleConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            class _Res:
                def __init__(self, rows):
                    self._rows = rows

                def fetchall(self):
                    return self._rows

                def fetchone(self):
                    return (True,)

            if "SET search_path" in sql:
                return _Res([])
            assert params[1] == role_name
            assert params[2] == "gemini-embedding-2"
            row = (
                f"Authoritative {role_name} guidance for containment steps.",
                f"role_{role_name}.pdf",
                2,
                0,
                "role",
                [role_name],
                "approved",
                True,
                "e" * 64,
                "gemini-embedding-2",
                {"embedding_dimensions": 384},
                0.15,
            )
            return _Res([row])

    class _GroqRateLimit(Exception):
        def __init__(self):
            super().__init__("GROQ_KEY_LEAK_429")
            self.status_code = 429

    class _FailingGroq:
        def invoke(self, _messages):
            raise _GroqRateLimit()

    class _BackupGemini:
        def invoke(self, messages):
            # Ensure only the authenticated role's context reached backup LLM.
            human_text = messages[1].content
            assert f"Authoritative {role_name} guidance" in human_text
            for other in SHARED_ROLES:
                if other != role_name:
                    assert f"Authoritative {other} guidance" not in human_text
            return type("Resp", (), {"content": f"Gemini backup response for {role_name}."})()

    _configure_chat_test_settings(monkeypatch)
    monkeypatch.setattr(rag_pipeline.settings, "LLM_PROVIDER", "groq")
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_LLM_BACKUP_ENABLED", True)
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_API_KEY", "GEMINI_SECRET_DO_NOT_LOG")
    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr("src.vector_store.register_vector", lambda _conn: None)
    monkeypatch.setattr("psycopg.connect", lambda **_kw: _RoleConn())
    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _FailingGroq())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _BackupGemini())

    set_identity(role=role_name, status="approved", user_id=f"user-backup-{role_name}")
    with caplog.at_level("INFO"):
        resp = client.post(
            "/api/v1/chat",
            json={"question": "What are the containment steps?"},
        )

    assert resp.status_code == 200
    payload = resp.json()
    assert payload == {
        "answer": f"Gemini backup response for {role_name}.",
        "sources": [{"source": f"role_{role_name}.pdf", "page": 2}],
        "retrieved_chunks": 1,
    }
    assert "provider=gemini" in caplog.text
    assert "GEMINI_SECRET_DO_NOT_LOG" not in caplog.text
    assert "GROQ_KEY_LEAK_429" not in caplog.text


def test_chat_returns_503_when_both_groq_and_gemini_backup_fail(client, monkeypatch, caplog):
    from src import rag_pipeline

    class _FakeEmbeddings:
        def embed_query(self, _text):
            return [0.1] * 384

    class _RoleConn:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, sql, params=None):
            class _Res:
                def __init__(self, rows):
                    self._rows = rows

                def fetchall(self):
                    return self._rows

                def fetchone(self):
                    return (True,)

            if "SET search_path" in sql:
                return _Res([])
            row = (
                "Containment steps runbook SECRET_CONTENT_BODY.",
                "role_super_admin.pdf",
                1,
                0,
                "role",
                ["super_admin"],
                "approved",
                True,
                "f" * 64,
                "gemini-embedding-2",
                {"embedding_dimensions": 384},
                0.15,
            )
            return _Res([row])

    class _FailingGroq:
        def invoke(self, _messages):
            err = RuntimeError("GROQ_SECRET_999")
            err.status_code = 503
            raise err

    class _FailingBackup:
        def invoke(self, _messages):
            err = RuntimeError("GEMINI_SECRET_999")
            err.status_code = 503
            raise err

    _configure_chat_test_settings(monkeypatch)
    monkeypatch.setattr(rag_pipeline.settings, "LLM_PROVIDER", "groq")
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_LLM_BACKUP_ENABLED", True)
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_API_KEY", "GEMINI_SECRET_999")
    monkeypatch.setattr("src.vector_store.get_embedding_model", lambda: _FakeEmbeddings())
    monkeypatch.setattr("src.vector_store.register_vector", lambda _conn: None)
    monkeypatch.setattr("psycopg.connect", lambda **_kw: _RoleConn())
    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _FailingGroq())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _FailingBackup())

    set_identity(role="super_admin", status="approved", user_id="user-both-fail")
    with caplog.at_level("ERROR"):
        resp = client.post(
            "/api/v1/chat",
            json={"question": "What are the containment steps?"},
        )

    assert resp.status_code == 503
    assert resp.json() == {"detail": "The RAG service is temporarily unavailable."}
    assert "GROQ_SECRET_999" not in caplog.text
    assert "GEMINI_SECRET_999" not in caplog.text
    assert "SECRET_CONTENT_BODY" not in caplog.text
