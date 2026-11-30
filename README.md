# KRYPTRION Phase II — Role-Based RAG Backend

## 1. Project Overview

KRYPTRION Phase II is a role-based Retrieval-Augmented Generation (RAG) backend designed to provide cybersecurity knowledge and KRYPTRION-specific information through controlled, authenticated retrieval.

The backend uses:

- Python and FastAPI for the API.
- LangChain for RAG orchestration.
- Supabase PostgreSQL with pgvector for vector storage.
- Sentence Transformers for embedding generation.
- Groq or xAI for language-model inference.
- Supabase JWT authentication and database-level role isolation.

The system separates shared cybersecurity knowledge from role-specific knowledge and enforces access restrictions at both the application and database levels.

## 2. Supported Roles

The system supports four roles:

| Role | Access |
|---|---|
| `soc_analyst` | Shared knowledge and SOC Analyst knowledge |
| `security_engineer` | Shared knowledge and Security Engineer knowledge |
| `it_operations` | Shared knowledge and IT Operations knowledge |
| `super_admin` | Shared knowledge and approved governance/platform administration knowledge |

Role-specific documents must never be exposed to unauthorized roles.

Super Admin access does not automatically grant access to private SOC, alert-triage, remediation, or other operational knowledge.

## 3. Architecture

### Retrieval flow

1. A user submits a question to the FastAPI endpoint.
2. The backend validates the Supabase JWT.
3. The user's profile is retrieved using the caller's JWT.
4. The backend verifies the account is approved and resolves the user's role.
5. The corresponding dedicated database reader connection is selected.
6. The question is converted into an embedding.
7. Supabase pgvector retrieves relevant approved chunks.
8. Database RLS and application-level checks enforce role isolation.
9. The LLM generates an answer using the authorized context.
10. The API returns the answer and source references.

### Storage

The final vector store is Supabase pgvector in the dedicated `rag` schema.

The existing FAISS files are retained as backups and are not the final runtime retrieval implementation.

Embedding configuration:

- Model: `sentence-transformers/all-MiniLM-L6-v2`
- Dimensions: 384
- Embeddings: normalized

## 4. Knowledge Organization

Knowledge is divided into two categories.

### Shared knowledge

General cybersecurity educational material is accessible to all four roles.

### Role-specific knowledge

Each role receives only its designated private knowledge section.

The current approved preprocessing manifest expects:

| Knowledge group | Expected chunks |
|---|---:|
| Shared | 37 |
| SOC Analyst | 30 |
| Security Engineer | 23 |
| IT Operations | 19 |
| Super Admin | 23 |
| **Total** | **132** |

The role-specific PDF uses explicit section boundaries to prevent cross-role content leakage.

Internal project documentation remains excluded until it has been reviewed, sanitized, classified, and explicitly approved.

## 5. Database Security

The dedicated `rag` schema contains the document storage and access-control functions.

Important security controls include:

- Row Level Security (RLS).
- Forced RLS on the document chunks table.
- Separate database reader credentials for each role.
- Read-only permissions for reader connections.
- A restricted ingestion database connection.
- A separate approval executor connection.
- Controlled document submission and approval functions.
- Document version management.
- Database-enforced self-approval prevention.

The ingestion connection is restricted to the document submission function. It must not be used for retrieval.

The approval connection is separate from ingestion and reader connections.

Never expose database credentials or privileged keys to frontend code.

## 6. Project Structure

```text
ADV_RAG/
├── data/
│   ├── roles/
│   └── shared/
├── docs/
│   ├── ARCHITECTURE.md
│   └── ROLE_ACCESS_CONTROL.md
├── src/
│   ├── access_control.py
│   ├── approval.py
│   ├── auth.py
│   ├── classification.py
│   ├── config.py
│   ├── document_loader.py
│   ├── embeddings.py
│   ├── identity.py
│   ├── ingest.py
│   ├── knowledge_ingestion.py
│   ├── prompts.py
│   ├── rag_pipeline.py
│   ├── retriever.py
│   ├── submission.py
│   └── vector_store.py
├── storage/
│   └── faiss/
├── tests/
├── .env
├── .env.example
├── .gitignore
├── requirements.txt
├── requirements-lock.txt
├── api.py
├── main.py
└── README.md
```

## 7. Local Setup

### Prerequisites

- Python version compatible with the tested environment.
- Access to the approved KRYPTRION development environment.
- Required Supabase configuration.
- A configured Groq or xAI provider.

### Create and activate a virtual environment

```powershell
python -m venv Kryptrion_RAG
.\Kryptrion_RAG\Scripts\Activate.ps1
```

If the environment already exists, activate it rather than recreating it.

### Install dependencies

For a reproducible installation using the tested dependency snapshot:

```powershell
python -m pip install -r requirements-lock.txt
```

For ordinary dependency installation:

```powershell
python -m pip install -r requirements.txt
```

### Configure environment variables

Use `.env.example` as the configuration reference.

Create or update the local `.env` file with the appropriate authorized development values.

Do not commit `.env` or disclose its contents.

Keep the original production configuration separate from staging and local development configuration.

## 8. Running the Backend

From the project root:

```powershell
python main.py
```

The application exposes the FastAPI API.

The following routes are implemented:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Application root |
| GET | `/health` | Health check |
| POST | `/api/v1/chat` | Authenticated RAG question |
| POST | `/api/v1/admin/documents/submit` | Super Admin document submission |
| POST | `/api/v1/admin/documents/{document_id}/decision` | Super Admin approval or rejection |

The administrative endpoints require an approved Super Admin identity.

## 9. Document Submission and Approval

The document workflow separates submission from approval.

1. Documents are loaded and preprocessed locally.
2. Classification metadata is validated.
3. Chunks and embeddings are prepared.
4. The submission function creates pending document records and staging chunks.
5. An authorized Super Admin makes an approval or rejection decision.
6. The database approval function controls activation and version promotion.

A submitted document must not become retrievable until it has been approved and activated.

The uploader must not approve their own submission.

**Important:** Do not execute `submit_knowledge_base()` or perform real ingestion until explicit approval has been granted.

## 10. Testing

Run compilation checks:

```powershell
python -m compileall src tests api.py main.py
```

Run the complete test suite:

```powershell
pytest -q
```

Check dependency compatibility:

```powershell
python -m pip check
```

The latest recorded local verification:

- Compilation successful.
- 122 tests passed.
- No broken requirements.
- One warning from the deliberately short HS256 key in a negative authentication test fixture.

These results demonstrate local test coverage; they do not establish successful production deployment or live semantic retrieval.

## 11. Security and Deployment Precautions

Before deployment:

- Verify production configuration separately.
- Keep DEBUG disabled.
- Keep permissive CORS disabled.
- Use HTTPS.
- Apply appropriate request-size limits, rate limits, and timeouts.
- Protect all database credentials.
- Verify JWT issuer, audience, and signing-key configuration.
- Preserve database RLS and dedicated reader connections.
- Verify role isolation using approved test identities.
- Review logging to ensure credentials and sensitive content are not exposed.
- Validate the deployed API before connecting the Phase I website.

Do not replace, rotate, or regenerate existing production credentials as part of routine testing.

Do not make production schema, data, environment, or deployment changes without explicit approval.

## 12. Current Development Status

The following work has been completed and locally verified:

- Core role-based RAG modules.
- Authentication and identity validation.
- Role-specific retrieval controls.
- Supabase pgvector integration code.
- Document classification and preprocessing.
- Atomic document submission workflow.
- Approval workflow integration.
- FastAPI endpoint implementation.
- Prompt and RAG pipeline corrections.
- PDF loader migration.
- Dependency verification.
- Local regression testing.

The following activities remain separate validation stages:

- Live Supabase semantic retrieval testing.
- Actual approved knowledge-base ingestion.
- Live LLM/API integration verification.
- Deployment and hosting validation.
- Phase I website integration.
- End-to-end production verification.

**KRYPTRION Phase II must be considered locally tested, not production-ready, until those remaining stages have been completed and verified.**