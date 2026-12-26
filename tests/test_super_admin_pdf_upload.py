"""API and submission tests for Super Admin incremental PDF upload and lifecycle."""

from __future__ import annotations

import base64
from io import BytesIO
import uuid

from fastapi.testclient import TestClient
from pypdf import PdfWriter
import pytest

import api
from src import auth, pdf_upload, submission
from src.config import settings


def _make_pdf_bytes(text: str = "KRYPTRION policy test content.") -> bytes:
    """Create a minimal valid single-page PDF using pypdf."""
    from reportlab.pdfgen import canvas  # pragma: no cover - optional fallback
    buf = BytesIO()
    c = canvas.Canvas(buf)
    c.drawString(72, 720, text)
    c.save()
    return buf.getvalue()


def _minimal_valid_pdf_bytes(text: str = "KRYPTRION cybersecurity policy.") -> bytes:
    """Build a valid single-page PDF without external dependencies beyond pypdf."""
    try:
        return _make_pdf_bytes(text)
    except ImportError:
        # Minimal valid 1-page PDF with Helvetica text stream readable by pypdf
        stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1")
        objects = [
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
            b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
            (
                b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
            ),
            b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
            (
                f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
                + stream
                + b"\nendstream\nendobj\n"
            ),
        ]
        out = bytearray(b"%PDF-1.4\n")
        offsets = []
        for obj in objects:
            offsets.append(len(out))
            out.extend(obj)
        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
        for off in offsets:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
                "ascii"
            )
        )
        return bytes(out)


def _mock_super_admin_auth(monkeypatch, *, role: str = "super_admin", status: str = "approved"):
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


class _FakeEmbedder:
    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [[0.01] * 384 for _ in texts]


def test_upload_requires_authentication():
    client = TestClient(api.app)
    resp = client.post("/api/v1/admin/documents/upload", json={})
    assert resp.status_code == 401


@pytest.mark.parametrize("role", ["soc_analyst", "security_engineer", "it_operations"])
def test_upload_rejects_non_super_admin_roles(monkeypatch, role):
    _mock_super_admin_auth(monkeypatch, role=role, status="approved")
    client = TestClient(api.app)
    resp = client.post(
        "/api/v1/admin/documents/upload",
        headers={"Authorization": "Bearer test-jwt"},
        json={
            "filename": "policy.pdf",
            "pdf_base64": base64.b64encode(_minimal_valid_pdf_bytes()).decode("ascii"),
            "group_key": "shared",
        },
    )
    assert resp.status_code == 403


def test_upload_rejects_unapproved_super_admin(monkeypatch):
    _mock_super_admin_auth(monkeypatch, role="super_admin", status="pending")
    client = TestClient(api.app)
    resp = client.post(
        "/api/v1/admin/documents/upload",
        headers={"Authorization": "Bearer test-jwt"},
        json={
            "filename": "policy.pdf",
            "pdf_base64": base64.b64encode(_minimal_valid_pdf_bytes()).decode("ascii"),
            "group_key": "shared",
        },
    )
    assert resp.status_code == 403


def test_upload_rejects_invalid_and_oversized_pdfs(monkeypatch):
    _mock_super_admin_auth(monkeypatch, role="super_admin", status="approved")
    client = TestClient(api.app)

    # 1. Invalid extension
    r_ext = client.post(
        "/api/v1/admin/documents/upload",
        headers={"Authorization": "Bearer test-jwt"},
        json={
            "filename": "policy.txt",
            "pdf_base64": base64.b64encode(b"not a pdf").decode("ascii"),
            "group_key": "shared",
        },
    )
    assert r_ext.status_code == 400

    # 2. Invalid %PDF- signature
    r_sig = client.post(
        "/api/v1/admin/documents/upload",
        headers={"Authorization": "Bearer test-jwt"},
        json={
            "filename": "policy.pdf",
            "pdf_base64": base64.b64encode(b"NOTPDF-1.4").decode("ascii"),
            "group_key": "shared",
        },
    )
    assert r_sig.status_code == 400

    # 3. Oversized PDF (> MAX_PDF_BYTES)
    monkeypatch.setattr(api, "MAX_PDF_BYTES", 64)
    monkeypatch.setattr(pdf_upload, "MAX_PDF_BYTES", 64)
    r_big = client.post(
        "/api/v1/admin/documents/upload",
        headers={"Authorization": "Bearer test-jwt"},
        json={
            "filename": "big.pdf",
            "pdf_base64": base64.b64encode(_minimal_valid_pdf_bytes()).decode("ascii"),
            "group_key": "shared",
        },
    )
    assert r_big.status_code == 400
    assert "exceeds max size" in r_big.json()["detail"].lower()


def test_upload_rejects_duplicate_and_scopes_by_embedding_model(monkeypatch):
    _mock_super_admin_auth(monkeypatch, role="super_admin", status="approved")
    monkeypatch.setattr("src.submission.get_embedding_model", lambda: _FakeEmbedder())
    monkeypatch.setattr(settings, "EMBEDDING_MODEL", "gemini-embedding-2")

    seen_calls: list[dict] = []

    def _fake_check_dup(*, file_sha256=None, content_hash=None, source=None, embedding_model=None):
        seen_calls.append(
            {
                "file_sha256": file_sha256,
                "content_hash": content_hash,
                "source": source,
                "embedding_model": embedding_model,
            }
        )
        return {"duplicate": True, "reason": "duplicate_file_sha256"}

    monkeypatch.setattr(api, "check_duplicate_document", _fake_check_dup)

    client = TestClient(api.app)
    resp = client.post(
        "/api/v1/admin/documents/upload",
        headers={"Authorization": "Bearer test-jwt"},
        json={
            "filename": "policy.pdf",
            "pdf_base64": base64.b64encode(_minimal_valid_pdf_bytes()).decode("ascii"),
            "group_key": "shared",
        },
    )
    assert resp.status_code == 409
    assert len(seen_calls) == 1
    assert seen_calls[0]["embedding_model"] == "gemini-embedding-2"


@pytest.mark.parametrize(
    ("group_key", "expected_scope", "expected_roles"),
    [
        ("shared", "shared", ["it_operations", "security_engineer", "soc_analyst", "super_admin"]),
        ("soc_analyst", "role", ["soc_analyst"]),
        ("security_engineer", "role", ["security_engineer"]),
        ("it_operations", "role", ["it_operations"]),
        ("super_admin", "role", ["super_admin"]),
    ],
)
def test_upload_validate_and_publish_preserves_knowledge_scopes(
    monkeypatch, group_key, expected_scope, expected_roles
):
    _mock_super_admin_auth(monkeypatch, role="super_admin", status="approved")
    monkeypatch.setattr("src.submission.get_embedding_model", lambda: _FakeEmbedder())
    monkeypatch.setattr(api, "check_duplicate_document", lambda **_kw: {"duplicate": False})

    staged_calls: list[dict] = []
    doc_id = str(uuid.uuid4())

    def _fake_stage_pdf_draft(**kwargs):
        staged_calls.append(kwargs)
        return {
            "document_id": doc_id,
            "document_version": 1,
            "source": kwargs["source"],
            "status": "draft",
            "chunks_staged": len(kwargs["chunks"]),
        }

    monkeypatch.setattr(api, "stage_pdf_draft", _fake_stage_pdf_draft)
    monkeypatch.setattr(
        api,
        "validate_staged_document",
        lambda **_kw: {"document_id": doc_id, "status": "validated"},
    )
    monkeypatch.setattr(
        api,
        "publish_document",
        lambda **_kw: {"document_id": doc_id, "status": "published", "previous_versions_superseded": 0},
    )

    client = TestClient(api.app)
    up = client.post(
        "/api/v1/admin/documents/upload",
        headers={"Authorization": "Bearer test-jwt"},
        json={
            "filename": f"{group_key}-guide.pdf",
            "pdf_base64": base64.b64encode(_minimal_valid_pdf_bytes()).decode("ascii"),
            "group_key": group_key,
        },
    )
    assert up.status_code == 200
    assert up.json()["status"] == "draft"
    assert staged_calls[0]["access_scope"] == expected_scope
    assert staged_calls[0]["allowed_roles"] == expected_roles

    val = client.post(
        f"/api/v1/admin/documents/{doc_id}/validate",
        headers={"Authorization": "Bearer test-jwt"},
    )
    assert val.status_code == 200
    assert val.json()["status"] == "validated"

    pub = client.post(
        f"/api/v1/admin/documents/{doc_id}/publish",
        headers={"Authorization": "Bearer test-jwt"},
    )
    assert pub.status_code == 200
    assert pub.json()["status"] == "published"


def test_check_duplicate_document_passes_embedding_model_to_rpc(monkeypatch):
    captured: list[tuple[str, tuple]] = []

    def _fake_rpc(sql: str, params: tuple, *, failure_message: str):
        captured.append((sql, params))
        return {"duplicate": False}

    monkeypatch.setattr(submission, "_call_submission_rpc", _fake_rpc)
    submission.check_duplicate_document(
        file_sha256="a" * 64,
        content_hash="b" * 64,
        source="doc.pdf",
        embedding_model="gemini-embedding-2",
    )
    assert len(captured) == 1
    assert captured[0][1] == ("a" * 64, "b" * 64, "doc.pdf", "gemini-embedding-2")

