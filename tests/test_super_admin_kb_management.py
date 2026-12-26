"""Offline tests for Super Admin Knowledge Base Management read endpoints and RPC wrappers."""

from __future__ import annotations

import json
from pathlib import Path
import uuid

from fastapi.testclient import TestClient
import pytest

import api
from src import auth, document_lifecycle as lifecycle
from src.config import settings


def _mock_auth(monkeypatch, *, role: str = "super_admin", status: str = "approved") -> str:
    user_id = str(uuid.uuid4())
    monkeypatch.setattr(auth, "verify_access_token", lambda _token: {"sub": user_id})

    async def _fake_get_user_profile(*, access_token: str, user_id: str):
        return {
            "user_id": user_id,
            "role": role,
            "account_status": status,
        }

    monkeypatch.setattr(auth, "get_user_profile", _fake_get_user_profile)
    return user_id


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/admin/documents",
        "/api/v1/admin/documents/audit",
        "/api/v1/admin/documents/summary",
        "/api/v1/admin/documents/health",
    ],
)
def test_kb_management_endpoints_require_authentication(path):
    client = TestClient(api.app)
    resp = client.get(path)
    assert resp.status_code == 401


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/admin/documents",
        "/api/v1/admin/documents/audit",
        "/api/v1/admin/documents/summary",
        "/api/v1/admin/documents/health",
    ],
)
@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("soc_analyst", "approved"),
        ("security_engineer", "approved"),
        ("it_operations", "approved"),
        ("super_admin", "pending"),
    ],
)
def test_kb_management_endpoints_reject_non_approved_super_admin(
    monkeypatch, path, role, status
):
    _mock_auth(monkeypatch, role=role, status=status)
    client = TestClient(api.app)
    resp = client.get(path, headers={"Authorization": "Bearer valid-jwt"})
    assert resp.status_code == 403


def test_admin_list_documents_preserves_legacy_contract_without_params(monkeypatch):
    _mock_auth(monkeypatch)
    expected = [{"document_id": str(uuid.uuid4()), "source": "legacy.pdf", "status": "published"}]
    monkeypatch.setattr(api, "list_documents", lambda: expected)
    monkeypatch.setattr(
        api,
        "list_documents_paginated",
        lambda **_kw: pytest.fail("Should not call paginated helper when no params are passed"),
    )

    client = TestClient(api.app)
    resp = client.get("/api/v1/admin/documents", headers={"Authorization": "Bearer valid-jwt"})
    assert resp.status_code == 200
    assert resp.json() == {"documents": expected}


def test_admin_list_documents_pagination_and_filtering(monkeypatch):
    _mock_auth(monkeypatch)
    captured = {}

    def fake_paginated(*, limit, offset, status, group_key):
        captured.update(limit=limit, offset=offset, status=status, group_key=group_key)
        return {
            "documents": [
                {
                    "document_id": str(uuid.uuid4()),
                    "source": "shared-policy.pdf",
                    "document_version": 2,
                    "document_type": "policy",
                    "access_scope": "shared",
                    "allowed_roles": [
                        "soc_analyst",
                        "security_engineer",
                        "it_operations",
                        "super_admin",
                    ],
                    "group_key": "shared",
                    "status": "published",
                    "is_active": True,
                    "chunk_count": 14,
                }
            ],
            "total_count": 1,
            "limit": limit,
            "offset": offset,
        }

    monkeypatch.setattr(api, "list_documents_paginated", fake_paginated)

    client = TestClient(api.app)
    resp = client.get(
        "/api/v1/admin/documents?limit=10&offset=5&status=published&group_key=shared",
        headers={"Authorization": "Bearer valid-jwt"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert captured == {"limit": 10, "offset": 5, "status": "published", "group_key": "shared"}
    assert body["total_count"] == 1
    assert body["documents"][0]["is_active"] is True
    assert body["documents"][0]["chunk_count"] == 14
    assert "content" not in body["documents"][0]
    assert "embedding" not in body["documents"][0]


def test_admin_document_audit_pagination_and_source_enrichment(monkeypatch):
    _mock_auth(monkeypatch)
    doc_id = str(uuid.uuid4())
    captured = {}

    def fake_audit_paginated(*, limit, offset, action, document_id):
        captured.update(limit=limit, offset=offset, action=action, document_id=document_id)
        return {
            "events": [
                {
                    "id": str(uuid.uuid4()),
                    "document_id": doc_id,
                    "source": "soc-runbook.pdf",
                    "document_version": 1,
                    "action": "published",
                    "actor_id": str(uuid.uuid4()),
                    "details": {"remarks": "Verified"},
                    "release_id": None,
                    "created_at": "2026-12-26T10:00:00Z",
                }
            ],
            "total_count": 1,
            "limit": limit,
            "offset": offset,
        }

    monkeypatch.setattr(api, "get_document_audit_paginated", fake_audit_paginated)

    client = TestClient(api.app)
    resp = client.get(
        f"/api/v1/admin/documents/audit?limit=20&offset=5&action=published&document_id={doc_id}",
        headers={"Authorization": "Bearer valid-jwt"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert captured == {"limit": 20, "offset": 5, "action": "published", "document_id": doc_id}
    assert body["total_count"] == 1
    assert body["events"][0]["source"] == "soc-runbook.pdf"


def test_admin_document_summary_returns_five_categories_and_empty_db(monkeypatch):
    _mock_auth(monkeypatch)
    empty_summary = {
        "total_documents": 0,
        "published_active_documents": 0,
        "draft_pending_documents": 0,
        "validated_documents": 0,
        "superseded_documents": 0,
        "failed_validations": 0,
        "failed_releases": 0,
        "categories": {
            "shared": 0,
            "soc_analyst": 0,
            "security_engineer": 0,
            "it_operations": 0,
            "super_admin": 0,
        },
        "last_published_at": None,
    }
    monkeypatch.setattr(api, "get_kb_summary", lambda: empty_summary)

    client = TestClient(api.app)
    resp = client.get(
        "/api/v1/admin/documents/summary",
        headers={"Authorization": "Bearer valid-jwt"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert set(body["categories"].keys()) == {
        "shared",
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    }
    assert body["total_documents"] == 0
    assert body["last_published_at"] is None


def test_admin_document_health_distinguishes_infrastructure_and_content(monkeypatch):
    _mock_auth(monkeypatch)
    monkeypatch.setattr(
        api,
        "_evaluate_readiness",
        lambda: (
            True,
            {
                "auth_config": "ok",
                "llm_config": "ok",
                "jwks": "ok",
                "database": "ok",
                "embedding": "ok",
            },
        ),
    )
    monkeypatch.setattr(
        api,
        "get_kb_detailed_health",
        lambda **_kw: {
            "tables_ready": True,
            "required_tables": {
                "document_registry": True,
                "document_staging": True,
                "document_chunks": True,
                "document_approvals": True,
                "document_lifecycle_audit": True,
                "document_releases": True,
                "document_release_items": True,
            },
            "total_active_chunks": 0,
            "matching_model_chunks": 0,
            "active_chunks_by_category": {
                "shared": 0,
                "soc_analyst": 0,
                "security_engineer": 0,
                "it_operations": 0,
                "super_admin": 0,
            },
            "embedding_model_consistent": True,
            "vector_dimensions_consistent": True,
            "recent_ingestion_failures": {"last_24h": 0, "last_7d": 0},
            "content_ready": False,
        },
    )

    client = TestClient(api.app)
    resp = client.get(
        "/api/v1/admin/documents/health",
        headers={"Authorization": "Bearer valid-jwt"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["infrastructure"]["ready"] is True
    assert body["content_health"]["content_ready"] is False
    assert body["content_health"]["embedding_model"] == settings.EMBEDDING_MODEL
    assert body["content_health"]["embedding_dimensions"] == settings.EMBEDDING_DIMENSIONS
    serialized = json.dumps(body)
    assert "SUPABASE_" not in serialized
    assert "password" not in serialized.lower()


def test_admin_kb_endpoints_sanitize_database_failures(monkeypatch):
    _mock_auth(monkeypatch)

    def raise_lifecycle_error(*_a, **_kw):
        raise lifecycle.DocumentLifecycleError("The document lifecycle operation could not be completed.")

    monkeypatch.setattr(api, "get_kb_summary", raise_lifecycle_error)
    monkeypatch.setattr(api, "get_kb_detailed_health", raise_lifecycle_error)
    monkeypatch.setattr(api, "list_documents_paginated", raise_lifecycle_error)
    monkeypatch.setattr(api, "get_document_audit_paginated", raise_lifecycle_error)

    client = TestClient(api.app)
    for path in (
        "/api/v1/admin/documents?limit=10",
        "/api/v1/admin/documents/audit?offset=0",
        "/api/v1/admin/documents/summary",
        "/api/v1/admin/documents/health",
    ):
        resp = client.get(path, headers={"Authorization": "Bearer valid-jwt"})
        assert resp.status_code == 503
        assert "postgresql://" not in resp.text
        assert "rag_approval" not in resp.text


def test_lifecycle_wrappers_validate_filters_and_call_expected_rpcs(monkeypatch):
    calls = []

    def fake_rpc(sql, params=(), *, invalid_message):
        calls.append((sql.strip(), params))
        return {"ok": True}

    monkeypatch.setattr(lifecycle, "_call_lifecycle_dict_rpc", fake_rpc)

    lifecycle.list_documents_paginated(limit=25, offset=10, status="published", group_key="soc_analyst")
    lifecycle.get_document_audit_paginated(limit=50, offset=0, action="published", document_id=None)
    lifecycle.get_kb_summary()
    lifecycle.get_kb_detailed_health(expected_model="gemini-embedding-2", expected_dimensions=384)

    assert "rag.admin_list_documents_paginated" in calls[0][0]
    assert calls[0][1] == (25, 10, "published", "soc_analyst")
    assert "rag.admin_document_audit_paginated" in calls[1][0]
    assert "rag.admin_kb_summary()" in calls[2][0]
    assert "rag.admin_kb_detailed_health" in calls[3][0]

    with pytest.raises(ValueError):
        lifecycle.list_documents_paginated(group_key="invalid_group")
    with pytest.raises(ValueError):
        lifecycle.list_documents_paginated(status="unknown_status")
    with pytest.raises(ValueError):
        lifecycle.get_document_audit_paginated(action="invalid_action")
    with pytest.raises(ValueError):
        lifecycle.get_kb_detailed_health(expected_model="", expected_dimensions=384)


def test_migration_005_security_and_grants_static_check():
    sql = Path("migrations/005_admin_kb_management_reads.sql").read_text(encoding="utf-8")
    assert "SECURITY DEFINER" in sql
    assert "STABLE" in sql
    assert "OWNER TO rag_approval_owner" in sql
    assert "IF session_user <> 'rag_approval_executor'" in sql
    assert "REVOKE ALL ON FUNCTION rag.admin_list_documents_paginated" in sql
    assert "REVOKE ALL ON FUNCTION rag.admin_kb_summary() FROM PUBLIC" in sql
    assert "GRANT EXECUTE ON FUNCTION rag.admin_kb_summary()\n    TO rag_approval_executor;" in sql
    assert "GRANT EXECUTE ON FUNCTION rag.admin_kb_detailed_health(text, integer)\n    TO rag_approval_executor;" in sql
    assert "GRANT EXECUTE ON" in sql and "authenticated" not in sql.split("GRANT EXECUTE ON", 1)[1]


def test_migration_005_null_safety_and_published_active_edge_cases():
    sql = Path("migrations/005_admin_kb_management_reads.sql").read_text(encoding="utf-8")
    assert "embedding_model IS DISTINCT FROM p_expected_model" in sql
    assert "NOT (embedding_model IS DISTINCT FROM p_expected_model)" in sql
    assert "embedding IS NULL" in sql
    assert "extensions.vector_dims(embedding) IS DISTINCT FROM p_expected_dims" in sql
    assert "WHERE r.status IN ('published', 'approved')" in sql
    assert "AND EXISTS (" in sql
    assert "WHERE c.document_id = r.id" in sql
    assert "AND c.is_active = TRUE" in sql


def test_migration_005_missing_table_guard_and_deterministic_audit_order():
    sql = Path("migrations/005_admin_kb_management_reads.sql").read_text(encoding="utf-8")
    assert "IF (v_tables->>'document_chunks')::boolean THEN" in sql
    assert "IF (v_tables->>'document_lifecycle_audit')::boolean THEN" in sql
    assert "ORDER BY ev.created_at DESC, ev.id DESC" in sql
    assert "ORDER BY a.created_at DESC, a.id DESC" in sql


def test_admin_document_health_returns_safe_degraded_when_tables_missing(monkeypatch):
    _mock_auth(monkeypatch)
    monkeypatch.setattr(
        api,
        "_evaluate_readiness",
        lambda: (True, {"database": "ok", "embedding": "ok"}),
    )
    monkeypatch.setattr(
        api,
        "get_kb_detailed_health",
        lambda **_kw: {
            "tables_ready": False,
            "required_tables": {
                "document_registry": True,
                "document_staging": True,
                "document_chunks": False,
                "document_approvals": True,
                "document_lifecycle_audit": False,
                "document_releases": True,
                "document_release_items": True,
            },
            "total_active_chunks": 0,
            "matching_model_chunks": 0,
            "active_chunks_by_category": {
                "shared": 0,
                "soc_analyst": 0,
                "security_engineer": 0,
                "it_operations": 0,
                "super_admin": 0,
            },
            "embedding_model_consistent": True,
            "vector_dimensions_consistent": True,
            "recent_ingestion_failures": {"last_24h": 0, "last_7d": 0},
            "content_ready": False,
        },
    )

    client = TestClient(api.app)
    resp = client.get(
        "/api/v1/admin/documents/health",
        headers={"Authorization": "Bearer valid-jwt"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["content_health"]["tables_ready"] is False
    assert body["content_health"]["content_ready"] is False
    assert "42P01" not in resp.text


def test_admin_document_audit_preserves_deterministic_tie_breaker_order(monkeypatch):
    _mock_auth(monkeypatch)
    same_ts = "2026-12-26T10:00:00Z"
    ev_b = str(uuid.UUID("ffffffff-0000-4000-8000-000000000002"))
    ev_a = str(uuid.UUID("11111111-0000-4000-8000-000000000001"))

    monkeypatch.setattr(
        api,
        "get_document_audit_paginated",
        lambda **_kw: {
            "events": [
                {"id": ev_b, "action": "published", "created_at": same_ts, "source": "a.pdf"},
                {"id": ev_a, "action": "validated", "created_at": same_ts, "source": "a.pdf"},
            ],
            "total_count": 2,
            "limit": 2,
            "offset": 0,
        },
    )

    client = TestClient(api.app)
    resp = client.get(
        "/api/v1/admin/documents/audit?limit=2&offset=0",
        headers={"Authorization": "Bearer valid-jwt"},
    )
    assert resp.status_code == 200
    ids = [ev["id"] for ev in resp.json()["events"]]
    assert ids == [ev_b, ev_a]
