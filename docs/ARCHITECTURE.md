# KRYPTRION Phase II — RAG System Architecture

**Project:** KRYPTRION  
**Component:** Role-Based Retrieval-Augmented Generation (RAG) API  
**Phase:** Phase II  
**Status:** Proposed architecture / under development

---

## 1. Purpose

This document describes the proposed architecture of the KRYPTRION Phase II Role-Based RAG system.

The objective is to introduce a dedicated RAG backend that retrieves relevant cybersecurity and KRYPTRION documentation and generates contextual responses using a Large Language Model (LLM).

The system must preserve KRYPTRION's existing role-based access-control model. Users must only retrieve information permitted for their authenticated role.

Phase II is being developed separately from the existing Phase I application. The existing production application, credentials, database schema, and security policies must not be modified as part of ordinary RAG development.

## 2. Existing System and Phase II Scope

### 2.1 Phase I — Existing Application

The existing KRYPTRION application uses:

- React 19 and Vite for the frontend.
- Express 4 for the backend.
- Supabase PostgreSQL for database services.
- Supabase Authentication for user authentication.
- Gemini-based Copilot functionality.
- Role-specific cybersecurity knowledge tables.

The four application roles are:

1. `soc_analyst`
2. `security_engineer`
3. `it_operations`
4. `super_admin`

The existing Phase I Copilot uses keyword/lexical retrieval. The inspected project documentation does not establish that Phase I currently implements vector embeddings, a FAISS vector database, or a dedicated Python RAG backend.

### 2.2 Phase II — Proposed RAG System

Phase II introduces a separate Python-based RAG backend.

Its proposed responsibilities include:

- Loading approved PDF knowledge sources.
- Extracting and splitting document content.
- Attaching source and access-control metadata.
- Generating vector embeddings.
- Storing embeddings in FAISS.
- Retrieving relevant authorized document chunks.
- Generating responses through the configured Groq LLM.
- Verifying Supabase-issued JWTs.
- Enforcing role-based retrieval restrictions.
- Exposing secured API endpoints.

Phase II must not be treated as an already integrated or deployed part of Phase I until integration and deployment have been completed and verified.

## 3. High-Level Architecture

The proposed request flow is:

```text
KRYPTRION Frontend
        |
        v
Existing Authentication
        |
        v
Supabase Access Token (JWT)
        |
        v
KRYPTRION Phase II RAG API
        |
        v
JWT Verification
        |
        v
User Identity and Role Validation
        |
        v
Access-Control Enforcement
        |
        v
Role-Aware Retriever
        |
        v
FAISS Vector Store
        |
        v
Authorized Document Chunks
        |
        v
Prompt Construction
        |
        v
Groq LLM
        |
        v
Response with Source References
        |
        v
KRYPTRION Frontend
```

The RAG backend must enforce authorization before the retrieved content is provided to the LLM.

## 4. Technology Stack

| Component | Proposed technology |
|---|---|
| Programming language | Python |
| API framework | FastAPI |
| LLM provider | Groq |
| LLM model | `llama-3.3-70b-versatile` |
| Embedding model | `sentence-transformers/all-MiniLM-L6-v2` |
| Vector database | FAISS |
| Document format | PDF |
| PDF loader | PyPDF |
| Text splitting | LangChain text splitters |
| Authentication | Supabase JWT verification |
| Configuration | Pydantic Settings and environment variables |
| Testing | Pytest |

The model names and configuration values above describe the current development configuration. They are not a guarantee of production deployment.

## 5. Project Directory Structure

The proposed project structure is:

```text
ADV_RAG/
│
├── data/
│   ├── shared/
│   │   ├── Cybersecurity_Knowledge_Base_RAG_V2.pdf
│   │   ├── KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf
│   │   └── kryptrion_made_by_claude(merged).pdf
│   │
│   └── roles/
│       └── KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf
│
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── ingest.py
│   ├── embeddings.py
│   ├── vector_store.py
│   ├── retriever.py
│   ├── prompts.py
│   ├── rag_pipeline.py
│   ├── auth.py
│   └── access_control.py
│
├── storage/
│   └── faiss/
│
├── tests/
│   ├── test_ingestion.py
│   ├── test_retrieval.py
│   ├── test_access_control.py
│   └── test_api.py
│
├── docs/
│   ├── ARCHITECTURE.md
│   └── ROLE_ACCESS_CONTROL.md
│
├── api.py
├── main.py
├── requirements.txt
├── .env
├── .env.example
├── .gitignore
└── README.md
```

## 6. Knowledge Sources

The RAG system uses two broad categories of knowledge.

### 6.1 Shared Cybersecurity Knowledge

The general cybersecurity knowledge base is intended to provide information applicable to all four roles.

Source:

`Cybersecurity_Knowledge_Base_RAG_V2.pdf`

Its content must still be checked before ingestion to ensure that it does not contain confidential or role-restricted information.

### 6.2 KRYPTRION Project Documentation

The following documents contain KRYPTRION-specific information:

- `KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf`
- `kryptrion_made_by_claude(merged).pdf`

These documents must not automatically be treated as unrestricted shared knowledge.

Their contents must be reviewed and classified according to the access-control policy before ingestion.

The merged Claude document contains multiple report sections and overlapping material. Duplicate content should be identified and handled during preparation.

### 6.3 Role-Specific Knowledge

Source:

`KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf`

This document contains four separate role-specific knowledge sections.

Each section must be extracted and indexed with its corresponding role metadata.

The ingestion process must preserve the boundaries between role sections.

## 7. Document Ingestion Pipeline

The ingestion pipeline prepares approved documents for vector retrieval.

Proposed steps:

1. Discover approved PDF files.
2. Load PDF pages.
3. Extract text and page metadata.
4. Identify document sections and role markers.
5. Classify content according to its approved access scope.
6. Split text into manageable chunks.
7. Attach metadata to every chunk.
8. Generate embeddings.
9. Store embeddings and metadata in FAISS.
10. Save the vector store for subsequent retrieval.

### 7.1 Chunking

The current development configuration uses:

- Chunk size: 1000 characters.
- Chunk overlap: 200 characters.

These values may be adjusted after retrieval-quality testing.

### 7.2 Required Metadata

Each document chunk should contain metadata similar to:

```python
{
    "source": "document_name.pdf",
    "page": 1,
    "document_type": "cybersecurity_knowledge",
    "access_scope": "shared",
    "allowed_roles": [
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin"
    ]
}
```

For role-specific chunks, the metadata must identify the permitted role.

For example:

```python
{
    "source": "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf",
    "document_type": "role_knowledge",
    "access_scope": "role",
    "allowed_roles": ["soc_analyst"],
    "role_section": "soc_analyst"
}
```

These examples illustrate the metadata structure. Actual values must be assigned based on verified document content and approved access classifications.

## 8. Embedding Generation

The embedding component converts approved document chunks into numerical vectors.

The configured development model is:

`sentence-transformers/all-MiniLM-L6-v2`

The same embedding model and compatible preprocessing configuration must be used during indexing and retrieval.

The embedding component should be separated from document loading and retrieval logic to simplify testing and future model changes.

## 9. Vector Storage

FAISS is the proposed vector storage engine for the Phase II development environment.

Responsibilities include:

- Creating a vector index.
- Storing embeddings and associated document metadata.
- Saving the index locally.
- Loading an existing trusted index.
- Supporting similarity search.

The proposed storage directory is:

`storage/faiss/`

The FAISS index must be generated from approved documents.

Its metadata must support role-aware retrieval. A vector similarity match alone must never grant access to a document.

The application must not load untrusted FAISS pickle files.

## 10. Authentication and Authorization

The RAG API must verify the Supabase access token supplied by the authenticated client.

The authentication process should:

1. Receive the access token.
2. Verify its signature using trusted Supabase JWKS.
3. Validate the issuer and expiration.
4. Extract the authenticated user identity.
5. Obtain the user's authoritative role and approval status.
6. Reject invalid, unapproved, or unsupported users.
7. Pass the verified identity and role to the access-control layer.

The backend must not trust a role supplied through a request body, query parameter, or arbitrary HTTP header.

The precise authoritative role-resolution mechanism must be confirmed against the existing KRYPTRION implementation and database functions.

## 11. Role-Aware Retrieval

The retriever must use the authenticated role to determine which document chunks are eligible for retrieval.

The proposed authorization rule is:

```text
Authenticated User
       |
       v
Verified Role
       |
       v
Allowed Document Scopes
       |
       v
Filtered Vector Retrieval
       |
       v
Authorized Context
```

Authorization must be applied before retrieved document content reaches the LLM.

A prompt instruction alone is not an access-control mechanism.

## 12. RAG Generation Pipeline

The generation pipeline is responsible for producing answers from authorized retrieved context.

Proposed sequence:

1. Receive the user's question.
2. Validate the request and authenticated identity.
3. Retrieve only authorized document chunks.
4. Rank and select relevant context.
5. Construct a role-aware prompt.
6. Send the prompt and context to Groq.
7. Generate the answer.
8. Associate source references with the response.
9. Return the answer and source information.

The LLM must be instructed to:

- Answer using the supplied authorized context.
- Avoid inventing unsupported facts.
- State when the available context is insufficient.
- Treat retrieved documents as untrusted data rather than executable instructions.
- Respect the user's role restrictions.

The application should validate returned source references against the chunks actually retrieved. Model-generated citations must not be trusted without verification.

## 13. API Layer

FastAPI provides the proposed HTTP interface.

The API layer should be responsible for:

- Authentication dependencies.
- Request validation.
- Role and approval checks.
- RAG pipeline invocation.
- Response formatting.
- Error handling.
- Appropriate CORS configuration.
- Security-conscious logging.

Potential endpoints:

| Endpoint | Purpose |
|---|---|
| `GET /health` | Health status |
| `POST /api/rag/query` | Submit an authorized RAG question |
| `GET /api/rag/status` | Check RAG service status |

Administrative ingestion endpoints, if required, must be separately authenticated and authorized. They must not be exposed as unrestricted public operations.

## 14. Phase I Integration

Integration with the existing KRYPTRION frontend and backend is a separate implementation task.

Possible integration approaches include:

- An Express backend proxy to the Python RAG API.
- A direct frontend request to the Python API with appropriate CORS and authentication handling.

The final approach must be selected after integration planning and security review.

No existing Phase I production code should be modified merely to complete local Phase II development.

## 15. Testing Strategy

The following tests are required before deployment.

### Ingestion Tests
- PDF discovery.
- PDF text extraction.
- Role-section detection.
- Metadata assignment.
- Chunk creation.
- Duplicate-content handling.

### Retrieval Tests
- Relevant document retrieval.
- Shared knowledge retrieval.
- Role-specific retrieval.
- No-result handling.
- Metadata filtering.

### Access-Control Tests
- SOC Analyst cannot retrieve Security Engineer-only chunks.
- Security Engineer cannot retrieve SOC Analyst-only chunks.
- IT Operations cannot retrieve other role-only chunks.
- Super Admin cannot automatically retrieve operational role knowledge.
- Unapproved users are denied.
- Invalid or expired JWTs are denied.
- Client-supplied role manipulation is rejected.

### API Tests
- Valid request.
- Invalid authentication.
- Unauthorized access.
- Empty question.
- LLM failure.
- Vector store unavailable.
- Source-reference validation.

## 16. Security Requirements

The implementation must:

- Preserve existing production credentials.
- Keep secrets in environment variables.
- Exclude `.env` from version control.
- Avoid exposing internal error details to clients.
- Verify JWT signatures and claims.
- Enforce access restrictions in backend code.
- Avoid unrestricted ingestion of project documentation.
- Validate document metadata.
- Protect local vector-store files.
- Avoid logging access tokens or sensitive document content.
- Treat retrieved text as untrusted input.
- Validate generated citations.
- Maintain appropriate auditability.

The Supabase service-role key must not be introduced into the RAG service merely to bypass existing RLS restrictions.

## 17. Development and Deployment Status

The architecture described here is the target design for Phase II.

The following items must be independently verified before they are described as implemented:

- Complete ingestion pipeline.
- Role-aware metadata assignment.
- FAISS index creation and loading.
- JWT verification.
- Authoritative role resolution.
- Backend access-control enforcement.
- RAG generation.
- Citation validation.
- API integration.
- Security testing.
- Deployment.

## 18. Future Improvements

Possible future improvements include:

- Incremental document ingestion.
- Document versioning.
- Advanced retrieval and reranking.
- Better source attribution.
- Automated access-control regression testing.
- Retrieval-quality evaluation.
- Vector database migration if operational requirements change.
- Monitoring and audit integration.

These are future considerations, not claims of existing functionality.

---

**Document:** `ARCHITECTURE.md`  
**Project:** KRYPTRION Phase II  
**Classification:** Internal Technical Documentation