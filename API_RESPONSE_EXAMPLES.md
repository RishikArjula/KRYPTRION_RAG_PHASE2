# KRYPTRION Phase II — API Request & Response Examples

All endpoints under `/api/v1/admin/*` require a verified JWT belonging to an approved `super_admin` (`account_status == "approved"` and `role == "super_admin"`). Unauthenticated callers receive `401`; non-admin callers receive `403`.

---

## 1. Upload Single PDF Draft (`POST /api/v1/admin/documents/upload`)

Supports either `multipart/form-data` (`file`, `group_key`, optional `source`, `document_type`) or `application/json`:

```json
{
  "filename": "soc_triage_v2.pdf",
  "pdf_base64": "JVBERi0xLjQK...",
  "group_key": "soc_analyst",
  "document_type": "procedure"
}
```

### `200 OK` (Staged as `draft`; never auto-published)

```json
{
  "document_id": "11111111-1111-1111-1111-111111111111",
  "document_version": 1,
  "source": "soc_triage_v2.pdf",
  "status": "draft",
  "release_id": null,
  "chunks_staged": 4,
  "page_count": 2,
  "file_sha256": "d4e5f6...",
  "content_hash": "a1b2c3..."
}
```

### Error Responses

- `400 Bad Request` — Missing `%PDF-` signature, encrypted/corrupt/blank PDF, disallowed form field, or invalid multipart `charset`:
  ```json
  { "detail": "Uploaded file 'bad.pdf' lacks a valid %PDF- file signature." }
  ```
- `409 Conflict` — Duplicate `file_sha256` or active/pending/draft `content_hash`:
  ```json
  { "detail": "A matching PDF or document version already exists." }
  ```
- `413 Payload Too Large` — Streaming body exceeds `_MAX_SINGLE_UPLOAD_REQUEST_BYTES` (`36 MiB`).

---

## 2. Upload Atomic 5-Group Release (`POST /api/v1/admin/releases/upload`)

### Request (`application/json`, `mode="five_group_pdfs"`)

```json
{
  "release_name": "kryptrion-v2",
  "mode": "five_group_pdfs",
  "groups": {
    "shared": { "filename": "shared.pdf", "pdf_base64": "JVBERi0..." },
    "soc_analyst": { "filename": "soc.pdf", "pdf_base64": "JVBERi0..." },
    "security_engineer": { "filename": "sec.pdf", "pdf_base64": "JVBERi0..." },
    "it_operations": { "filename": "it.pdf", "pdf_base64": "JVBERi0..." },
    "super_admin": { "filename": "admin.pdf", "pdf_base64": "JVBERi0..." }
  }
}
```

*(Also supports `mode="combined_role_pdf"` with `shared_file` and `role_file` delimited by `[ROLE_SECTION_START: <role>] ... [ROLE_SECTION_END: <role>]`, as well as `multipart/form-data`.)*

### `200 OK`

```json
{
  "release_id": "22222222-2222-2222-2222-222222222222",
  "release_name": "kryptrion-v2",
  "release_type": "five_group_release",
  "status": "draft",
  "group_count": 5,
  "items": [
    {
      "group_key": "it_operations",
      "document_id": "...",
      "document_version": 1,
      "source": "it.pdf",
      "status": "draft",
      "release_id": "22222222-2222-2222-2222-222222222222",
      "chunks_staged": 3
    }
  ]
}
```

---

## 3. Validate & Publish Single Document

### `POST /api/v1/admin/documents/{document_id}/validate`

Optional JSON body: `{ "validation_report": { "reviewer_notes": "Checked pages 1-4" } }` (or empty body).

**`200 OK`:**
```json
{
  "document_id": "11111111-1111-1111-1111-111111111111",
  "document_version": 1,
  "source": "soc_triage_v2.pdf",
  "status": "validated",
  "chunks_validated": 4
}
```

### `POST /api/v1/admin/documents/{document_id}/publish`

Optional JSON body: `{ "remarks": "Published by single Super Admin" }`.

**`200 OK`:**
```json
{
  "document_id": "11111111-1111-1111-1111-111111111111",
  "document_version": 1,
  "source": "soc_triage_v2.pdf",
  "status": "published",
  "chunks_activated": 4,
  "previous_versions_superseded": 1
}
```

### Common Lifecycle Error Responses (`validate`, `publish`, `deactivate`, `restore`, `releases`)

- `400 Bad Request` (`LifecycleStateError` or `ValueError`): e.g., attempting to validate or publish one member of a `five_group_release` individually, or invalid state transition:
  ```json
  { "detail": "The document lifecycle request contains invalid data or state transition." }
  ```
- `404 Not Found` (`LifecycleNotFoundError` / PostgreSQL SQLSTATE `P0002`):
  ```json
  { "detail": "The requested document or release was not found." }
  ```
- `503 Service Unavailable` (`DocumentLifecycleError`): transient DB connectivity failure.

---

## 4. Validate, Publish & Inspect Atomic Five-Group Releases

### `POST /api/v1/admin/releases/{release_id}/validate` -> `200 OK`

```json
{
  "release_id": "22222222-2222-2222-2222-222222222222",
  "release_name": "kryptrion-v2",
  "release_type": "five_group_release",
  "status": "validated",
  "group_count": 5,
  "items": [
    {
      "group_key": "shared",
      "document_id": "...",
      "document_version": 1,
      "source": "shared.pdf",
      "status": "validated",
      "chunks_validated": 6
    }
  ]
}
```

### `POST /api/v1/admin/releases/{release_id}/publish` -> `200 OK`

```json
{
  "release_id": "22222222-2222-2222-2222-222222222222",
  "release_name": "kryptrion-v2",
  "release_type": "five_group_release",
  "status": "published",
  "group_count": 5,
  "items": [
    {
      "group_key": "shared",
      "document_id": "...",
      "document_version": 1,
      "source": "shared.pdf",
      "status": "published",
      "chunks_activated": 6,
      "previous_versions_superseded": 1
    }
  ]
}
```

### `GET /api/v1/admin/releases` & `GET /api/v1/admin/releases/{release_id}` -> `200 OK`

Returns list of releases (`{"releases": [...]}`) or full release metadata with linked `items` array (`group_key`, `document_id`, `source`, `document_version`, `access_scope`, `allowed_roles`, `status`, `content_hash`, `file_sha256`).
