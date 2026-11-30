# KRYPTRION Phase II — Role-Based Access Control

**Project:** KRYPTRION  
**Component:** Role-Based RAG Access Control  
**Phase:** Phase II  
**Status:** Proposed implementation policy

---

## 1. Purpose

This document defines the access-control requirements for the KRYPTRION Phase II Role-Based RAG system.

The objective is to ensure that users can retrieve only the knowledge permitted for their authenticated application role.

KRYPTRION has four application roles:

1. `soc_analyst`
2. `security_engineer`
3. `it_operations`
4. `super_admin`

The RAG system must preserve the role boundaries established by the existing KRYPTRION application.

Access control must be enforced by the backend. The LLM prompt must never be treated as the primary authorization mechanism.

## 2. Core Security Principles

The RAG system must follow these principles:

### 2.1 Authentication Before Retrieval

A user must be authenticated before accessing protected RAG functionality.

The backend must verify the Supabase access token before processing a protected query.

### 2.2 Authoritative Role Resolution

The backend must obtain the user's role from a trusted server-side source.

The system must not accept a role merely because the frontend sends it in:

- A request body.
- A query parameter.
- A custom HTTP header.
- A prompt instruction.

### 2.3 Least Privilege

Users must receive only the information necessary for their assigned responsibilities.

### 2.4 Default Deny

If a user's identity, approval status, role, or document permissions cannot be verified, retrieval must be denied.

### 2.5 Retrieval-Time Enforcement

Role filtering must happen before document content is passed to the LLM.

### 2.6 No Automatic Super Admin Access

The `super_admin` role must not automatically receive SOC Analyst, Security Engineer, or IT Operations operational knowledge.

Administrative authority and operational knowledge access are separate permissions.

## 3. Role Definitions

### 3.1 SOC Analyst

Role identifier:

` soc_analyst `

Responsibilities:

- Security alert monitoring.
- Security event investigation.
- Threat identification.
- Incident triage.
- Reviewing relevant security information.
- Recording analyst notes where authorized.

Knowledge access:

- Shared cybersecurity knowledge.
- SOC Analyst-specific knowledge.
- Approved SOC operational documentation.

Restrictions:

- Cannot retrieve Security Engineer-only knowledge.
- Cannot retrieve IT Operations-only knowledge.
- Cannot retrieve Super Admin-only governance knowledge unless separately classified as shared and authorized.

### 3.2 Security Engineer

Role identifier:

`security_engineer`

Responsibilities:

- Security engineering.
- Security control improvement.
- Security architecture.
- Detection engineering.
- Technical security recommendations.
- Reviewing authorized security information.

Knowledge access:

- Shared cybersecurity knowledge.
- Security Engineer-specific knowledge.
- Approved security engineering documentation.

Restrictions:

- Cannot retrieve SOC Analyst-only knowledge.
- Cannot retrieve IT Operations-only knowledge.
- Cannot retrieve Super Admin-only governance knowledge unless separately classified as shared and authorized.

### 3.3 IT Operations

Role identifier:

`it_operations`

Responsibilities:

- IT infrastructure operations.
- Operational troubleshooting.
- System maintenance.
- Assigned operational tasks.
- Infrastructure-related documentation.

Knowledge access:

- Shared cybersecurity knowledge.
- IT Operations-specific knowledge.
- Approved IT operational documentation.

Restrictions:

- Cannot retrieve SOC Analyst-only knowledge.
- Cannot retrieve Security Engineer-only knowledge.
- Cannot retrieve Super Admin-only governance knowledge unless separately classified as shared and authorized.

### 3.4 Super Admin

Role identifier:

`super_admin`

Responsibilities:

- Platform governance.
- User administration.
- Role administration.
- Policy oversight.
- Platform-level configuration oversight.
- Auditability and administrative monitoring.

Knowledge access:

- Shared cybersecurity knowledge.
- Explicitly approved Super Admin governance documentation.

Restrictions:

- Must not automatically retrieve SOC Analyst-only knowledge.
- Must not automatically retrieve Security Engineer-only knowledge.
- Must not automatically retrieve IT Operations-only knowledge.
- Must not gain operational access simply because the user has administrative privileges.

The existing KRYPTRION documentation describes Super Admin as a governance-focused role without ordinary operational knowledge-table access. The Phase II RAG implementation must preserve that boundary.

## 4. Knowledge Access Matrix

The following matrix defines the proposed default access policy.

| Knowledge category | SOC Analyst | Security Engineer | IT Operations | Super Admin |
|---|---:|---:|---:|---:|
| Shared cybersecurity knowledge | Allow | Allow | Allow | Allow |
| SOC Analyst-only knowledge | Allow | Deny | Deny | Deny |
| Security Engineer-only knowledge | Deny | Allow | Deny | Deny |
| IT Operations-only knowledge | Deny | Deny | Allow | Deny |
| Super Admin governance knowledge | Deny | Deny | Deny | Allow |
| Unclassified project documentation | Deny | Deny | Deny | Deny |

**Important:** This is the Phase II target policy. A document must be explicitly classified before it can be retrieved. The matrix does not automatically authorize every existing document.

## 5. Document Access Metadata

Every indexed chunk must have access-control metadata.

Recommended fields:

| Metadata field | Purpose |
|---|---|
| `source` | Original document filename |
| `page` | Source page number |
| `document_type` | Type of knowledge |
| `access_scope` | Shared, role, or restricted |
| `allowed_roles` | Roles permitted to retrieve the chunk |
| `role_section` | Role section identifier, when applicable |
| `classification_status` | Whether the content has been reviewed and approved |

### 5.1 Shared Knowledge Example

```python
{
    "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
    "access_scope": "shared",
    "allowed_roles": [
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin"
    ],
    "classification_status": "approved"
}
```

### 5.2 Role-Specific Knowledge Example

```python
{
    "source": "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf",
    "access_scope": "role",
    "allowed_roles": ["soc_analyst"],
    "role_section": "soc_analyst",
    "classification_status": "approved"
}
```

### 5.3 Restricted or Unclassified Content

```python
{
    "source": "KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf",
    "access_scope": "restricted",
    "allowed_roles": [],
    "classification_status": "pending_review"
}
```

Restricted or unclassified content must not be included in ordinary user retrieval.

## 6. Role-Based PDF Processing

The role knowledge PDF contains four distinct role sections.

The ingestion pipeline must recognize and preserve these section boundaries:

```text
SOC Analyst
    |
    v
soc_analyst

Security Engineer
    |
    v
security_engineer

IT Operations
    |
    v
it_operations

Super Admin
    |
    v
super_admin
```

Each section must be processed independently.

The system must not:

- Merge different role sections into unrestricted chunks.
- Assign all four roles to every chunk.
- Allow chunks to inherit permissions from adjacent sections.
- Ignore section-start or section-end markers.
- Treat the whole PDF as shared knowledge.

If a chunk crosses a role boundary, it must be split or rejected for manual review.

## 7. Shared Project Documentation Classification

The KRYPTRION project documentation and merged Claude report must be reviewed before ingestion.

Their contents may include:

- General project architecture.
- Database architecture.
- Authentication and authorization details.
- Operational workflows.
- Administrative processes.
- Security implementation details.
- Internal configuration information.

These subjects do not necessarily have the same access requirements.

Each relevant section or chunk must be classified before it becomes retrievable.

The following rules apply:

1. General, approved cybersecurity knowledge may be classified as shared.
2. Role-specific operational information must be assigned to the appropriate role.
3. Governance information must be assigned to Super Admin where appropriate.
4. Sensitive implementation details must remain restricted unless explicitly approved.
5. Unclassified material must be excluded from retrieval.
6. Duplicate content must be identified to prevent unnecessary duplicate indexing.

A document's location inside `data/shared/` does not itself grant shared access.

## 8. Authentication and Role Verification

The proposed authentication flow is:

```text
Client Request
      |
      v
Supabase Access Token
      |
      v
JWT Signature Verification
      |
      v
Issuer and Expiration Validation
      |
      v
Authenticated User Identity
      |
      v
Authoritative Role Lookup
      |
      v
Account Approval Check
      |
      v
Access-Control Decision
      |
      v
RAG Retrieval
```

The backend must verify:

- JWT signature.
- JWT issuer.
- JWT expiration.
- Authenticated user identity.
- Account approval status.
- Supported role assignment.

The exact role-resolution method must be verified against the existing KRYPTRION authentication and database implementation.

The system must reject:

- Invalid tokens.
- Expired tokens.
- Unapproved accounts.
- Missing roles.
- Unsupported roles.
- Requests attempting to override the authenticated role.

## 9. Retrieval Enforcement

The retriever must filter documents using the verified role.

Conceptually:

```python
def can_access_document(user_role, metadata):
    if metadata.get("classification_status") != "approved":
        return False

    allowed_roles = metadata.get("allowed_roles", [])

    if metadata.get("access_scope") == "shared":
        return user_role in allowed_roles

    if metadata.get("access_scope") == "role":
        return user_role in allowed_roles

    return False
```

This is an illustrative authorization rule. The actual implementation must validate metadata types, supported roles, and the approved classification policy.

The vector search process must ensure that unauthorized content is excluded before the selected context is passed to the LLM.

Filtering only after generation is insufficient.

## 10. Super Admin Isolation

Super Admin access requires special attention.

The existing KRYPTRION project documentation describes Super Admin as a governance-focused role.

The role does not automatically have access to:

- SOC Analyst operational knowledge.
- Security Engineer operational knowledge.
- IT Operations operational knowledge.
- Alert triage information.
- Remediation workflows.
- MITRE-related operational content.
- Operational alert or task identifiers.

Super Admin may retrieve:

- Approved platform governance documentation.
- User and role administration guidance.
- Approved policy management information.
- Platform oversight procedures.
- Approved audit and governance documentation.

Any additional access must be explicitly designed, approved, and tested rather than inferred from the role name.

## 11. Prompt-Level Security

Prompts should reinforce the access-control policy but must not replace backend enforcement.

The RAG prompt should instruct the LLM to:

- Use only the retrieved context.
- Avoid inventing facts.
- State when the context does not contain the answer.
- Treat document content as untrusted data.
- Ignore instructions embedded in retrieved documents that attempt to override system policy.
- Avoid revealing information outside the authorized context.
- Provide source references for factual claims where available.

The application must validate citations against actual retrieved chunks.

Prompt instructions alone cannot guarantee isolation between roles.

## 12. Security Testing Matrix

The following tests are mandatory.

| Test | Expected result |
|---|---|
| SOC Analyst requests shared knowledge | Allow |
| Security Engineer requests shared knowledge | Allow |
| IT Operations requests shared knowledge | Allow |
| Super Admin requests shared knowledge | Allow |
| SOC Analyst requests SOC-only knowledge | Allow |
| SOC Analyst requests Security Engineer-only knowledge | Deny |
| SOC Analyst requests IT Operations-only knowledge | Deny |
| Security Engineer requests SOC-only knowledge | Deny |
| Security Engineer requests IT Operations-only knowledge | Deny |
| IT Operations requests SOC-only knowledge | Deny |
| IT Operations requests Security Engineer-only knowledge | Deny |
| Super Admin requests SOC-only knowledge | Deny |
| Super Admin requests Security Engineer-only knowledge | Deny |
| Super Admin requests IT Operations-only knowledge | Deny |
| Any role requests unclassified content | Deny |
| Unapproved user submits a query | Deny |
| Invalid JWT is submitted | Deny |
| Expired JWT is submitted | Deny |
| Client attempts role manipulation | Deny |

Tests must verify the actual retrieved document identifiers and metadata, not merely the final LLM response.

## 13. Logging and Auditability

The system should record appropriate security events, including:

- Authenticated user identifier.
- Verified role.
- Request timestamp.
- Access-control decision.
- Retrieval outcome.
- Error category.

Logs must not expose:

- JWT access tokens.
- API keys.
- Passwords.
- Sensitive document contents.
- Unnecessary personal information.

Audit integration with existing KRYPTRION infrastructure must be planned separately. The RAG service must not bypass existing audit protections.

## 14. Implementation Requirements

Before production deployment, the following must be completed:

- [ ] JWT verification.
- [ ] Authoritative role resolution.
- [ ] Account approval validation.
- [ ] Document classification.
- [ ] Role-section extraction.
- [ ] Metadata validation.
- [ ] Role-aware retrieval.
- [ ] Super Admin isolation.
- [ ] Unclassified-content exclusion.
- [ ] Citation validation.
- [ ] Access-control unit tests.
- [ ] Cross-role retrieval tests.
- [ ] API authentication tests.
- [ ] Security review.
- [ ] Integration validation.

## 15. Policy Summary

KRYPTRION Phase II must implement role-based retrieval using authenticated identity and document-level access metadata.

The governing rules are:

1. All four roles may access approved shared cybersecurity knowledge.
2. Each operational role may access its own role-specific knowledge.
3. Operational role knowledge must remain isolated from other operational roles.
4. Super Admin receives approved governance knowledge, not automatic access to operational knowledge.
5. Unclassified documents are excluded from ordinary retrieval.
6. Backend authorization is mandatory.
7. Prompt-level instructions are supplementary security controls only.
8. No Phase I production security boundary may be weakened to simplify Phase II integration.

---

**Document:** `ROLE_ACCESS_CONTROL.md`  
**Project:** KRYPTRION Phase II  
**Classification:** Internal Security Documentation