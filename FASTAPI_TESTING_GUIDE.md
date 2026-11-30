# KRYPTRION Phase II — FastAPI & PostgreSQL Testing Guide

This guide documents all commands used to verify KRYPTRION Phase II locally without connecting to production Supabase or modifying production data.

---

## 1. Local FastAPI Development Startup Check

Start `uvicorn` bound to localhost in development mode (does not contact Supabase on startup, nor execute ingestion or publishing):

```powershell
# PowerShell: start, probe /health/live + /openapi.json, then terminate cleanly
.venv\Scripts\python.exe -c "import subprocess, sys, time, urllib.request, os, json; env = os.environ.copy(); env['APP_ENV'] = 'development'; p = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'api:app', '--host', '127.0.0.1', '--port', '8019', '--log-level', 'warning'], env=env); time.sleep(2.5); print('LIVE:', urllib.request.urlopen('http://127.0.0.1:8019/health/live', timeout=3).read().decode()); print('PATHS:', len(json.loads(urllib.request.urlopen('http://127.0.0.1:8019/openapi.json', timeout=3).read().decode())['paths'])); p.terminate(); p.wait(timeout=5)"
```

Observed local result:
- `LIVE: {"status":"healthy","application":"KRYPTRION Role-Based RAG API"}`
- `21` OpenAPI paths registered (`25` Starlette route entries including docs/OpenAPI).

---

## 2. Running Automated Python Test Suites

### Syntax Compilation Check

```powershell
.venv\Scripts\python.exe -m py_compile api.py src\pdf_upload.py src\submission.py src\document_lifecycle.py tests\test_lifecycle_release_pdf.py tests\test_api.py
```

### Core Offline Pytest Suite (351 tests)

```powershell
.venv\Scripts\python.exe -m pytest --ignore=tests/test_api.py -q
```

### Verbose Phase II PDF/Lifecycle/Release Tests (6 tests)

```powershell
.venv\Scripts\python.exe -m pytest tests/test_lifecycle_release_pdf.py -v
```

### FastAPI Route & Security Pytest Suite (82 tests)

```powershell
.venv\Scripts\python.exe -m pytest tests/test_api.py -q
```

> [!NOTE]
> All unit and API tests mock database connections (`psycopg.connect`) and embeddings (`get_embedding_model`) so they execute deterministically offline with zero production DB or external API dependency.

---

## 3. Isolated Disposable PostgreSQL 17 SQL Verification

To test real PostgreSQL DDL/PLpgSQL execution (`001` + `002`) without touching `kryptrion_rag_test` or production Supabase:

```powershell
# 1. Start a disposable container using test-only credentials
docker run --rm -d --name kryptrion-sql-verify -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=verifypw -e POSTGRES_DB=kryptrion_verify pgvector/pgvector:pg17

# 2. Copy test-only bootstrap, migrations 001 & 002, and SQL verification script
docker cp verification\bootstrap_kryptrion_verify.sql kryptrion-sql-verify:/tmp/bootstrap.sql
docker cp migrations\001_document_lifecycle.sql kryptrion-sql-verify:/tmp/001.sql
docker cp migrations\002_lifecycle_release_and_pdf_upload.sql kryptrion-sql-verify:/tmp/002.sql
docker cp verification\verify_sql_lifecycle.sql kryptrion-sql-verify:/tmp/verify.sql

# 3. Execute in sequence with ON_ERROR_STOP=1
docker exec kryptrion-sql-verify psql -U postgres -d kryptrion_verify -v ON_ERROR_STOP=1 -f /tmp/bootstrap.sql
docker exec kryptrion-sql-verify psql -U postgres -d kryptrion_verify -v ON_ERROR_STOP=1 -f /tmp/001.sql
docker exec kryptrion-sql-verify psql -U postgres -d kryptrion_verify -v ON_ERROR_STOP=1 -f /tmp/002.sql
docker exec kryptrion-sql-verify psql -U postgres -d kryptrion_verify -v ON_ERROR_STOP=1 -f /tmp/verify.sql

# 4. Cleanup disposable container when finished
docker rm -f kryptrion-sql-verify
```

---

## 4. Example API Calls for Staging Verification

With an approved `super_admin` JWT stored in `$TOKEN` and a local/staging server running against a **non-production test DB**:

```powershell
# Multipart single PDF upload (remains in 'draft', never auto-published)
curl.exe -X POST "http://127.0.0.1:8000/api/v1/admin/documents/upload" `
  -H "Authorization: Bearer $TOKEN" `
  -F "group_key=soc_analyst" `
  -F "file=@.\sample_soc.pdf;type=application/pdf"

# Validate staged draft -> 'validated'
curl.exe -X POST "http://127.0.0.1:8000/api/v1/admin/documents/<document_id>/validate" `
  -H "Authorization: Bearer $TOKEN" `
  -H "Content-Type: application/json" `
  -d "{}"

# Publish single validated document -> 'published'
curl.exe -X POST "http://127.0.0.1:8000/api/v1/admin/documents/<document_id>/publish" `
  -H "Authorization: Bearer $TOKEN" `
  -H "Content-Type: application/json" `
  -d '{"remarks": "Verified SOC runbook update"}'

# Upload 5 canonical group PDFs atomically -> release 'draft'
curl.exe -X POST "http://127.0.0.1:8000/api/v1/admin/releases/upload" `
  -H "Authorization: Bearer $TOKEN" `
  -F "release_name=kryptrion-v2" `
  -F "mode=five_group_pdfs" `
  -F "shared=@.\shared.pdf;type=application/pdf" `
  -F "soc_analyst=@.\soc.pdf;type=application/pdf" `
  -F "security_engineer=@.\sec.pdf;type=application/pdf" `
  -F "it_operations=@.\it.pdf;type=application/pdf" `
  -F "super_admin=@.\admin.pdf;type=application/pdf"

# Validate and atomically publish the 5-group release
curl.exe -X POST "http://127.0.0.1:8000/api/v1/admin/releases/<release_id>/validate" -H "Authorization: Bearer $TOKEN"
curl.exe -X POST "http://127.0.0.1:8000/api/v1/admin/releases/<release_id>/publish" -H "Authorization: Bearer $TOKEN"
```
