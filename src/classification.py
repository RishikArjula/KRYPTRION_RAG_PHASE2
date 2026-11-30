"""Document classification and page-level ingestion approval rules."""

VALID_ROLES = {
    "soc_analyst",
    "security_engineer",
    "it_operations",
    "super_admin",
}

ALL_ROLES = sorted(VALID_ROLES)

_SHARED_CLASSIFICATION = {
    "document_type": "cybersecurity_knowledge",
    "access_scope": "shared",
    "allowed_roles": ALL_ROLES.copy(),
    "classification_status": "approved",
}

APPROVED_DOCUMENTS = {
    "Cybersecurity_Knowledge_Base_RAG_V2.pdf": _SHARED_CLASSIFICATION.copy(),
}

_ROLE_SECTIONS = {
    "soc_analyst": {
        "start_page": 8,
        "end_page": 14,
        "document_type": "role_knowledge",
    },
    "security_engineer": {
        "start_page": 15,
        "end_page": 20,
        "document_type": "role_knowledge",
    },
    "it_operations": {
        "start_page": 21,
        "end_page": 25,
        "document_type": "role_knowledge",
    },
    "super_admin": {
        "start_page": 26,
        "end_page": 31,
        "document_type": "role_knowledge",
    },
}

ROLE_SECTION_DOCUMENTS = {
    "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf": _ROLE_SECTIONS.copy(),
}

PENDING_DOCUMENTS = {
    "KRYPTRION_COMPLETE_PROJECT_DOCUMENTATION.pdf":
        "Project documentation requires section-level classification.",
    "kryptrion_merged.pdf":
        "Merged documentation requires section-level classification and deduplication.",
    "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf":
        "Only the four explicitly registered role sections are eligible; pages 1-7 remain pending.",
}

def get_document_classification(filename: str) -> dict:
    """Return whole-document classification for approved shared documents."""

    if filename == "Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf":
        filename = "Cybersecurity_Knowledge_Base_RAG_V2.pdf"

    if filename in APPROVED_DOCUMENTS:
        return APPROVED_DOCUMENTS[filename].copy()

    if filename in PENDING_DOCUMENTS:
        return {
            "classification_status": "pending",
            "reason": PENDING_DOCUMENTS[filename],
        }

    raise ValueError(
        f"Document is not registered for ingestion: {filename}"
    )


def get_role_section_classification(
    filename: str,
    role: str,
    page_number: int,
) -> dict:
    """Return role-only classification when the page is in its approved range."""

    if role not in VALID_ROLES:
        raise ValueError(f"Invalid role: {role}")

    document_sections = ROLE_SECTION_DOCUMENTS.get(filename)

    if not document_sections or role not in document_sections:
        raise ValueError(
            f"No approved role section registered for {filename}: {role}"
        )

    section = document_sections[role]

    if (
        isinstance(page_number, bool)
        or not isinstance(page_number, int)
        or not section["start_page"] <= page_number <= section["end_page"]
    ):
        raise PermissionError(
            f"Page {page_number} is outside the approved {role} section."
        )

    return {
        "document_type": section["document_type"],
        "access_scope": "role",
        "allowed_roles": [role],
        "classification_status": "approved",
        "section": role,
    }


def validate_document_metadata(metadata: dict) -> bool:
    """Validate document classification and role permissions."""

    if not isinstance(metadata, dict):
        return False

    if metadata.get("classification_status") != "approved":
        return False

    if not isinstance(metadata.get("source"), str) or not metadata["source"].strip():
        return False

    if not isinstance(metadata.get("document_type"), str) or not metadata["document_type"].strip():
        return False

    access_scope = metadata.get("access_scope")
    if access_scope not in {"shared", "role"}:
        return False

    allowed_roles = metadata.get("allowed_roles")

    if not isinstance(allowed_roles, list) or not allowed_roles:
        return False

    if any(
        not isinstance(role, str) or role not in VALID_ROLES
        for role in allowed_roles
    ):
        return False

    if len(set(allowed_roles)) != len(allowed_roles):
        return False

    if access_scope == "shared":
        return set(allowed_roles) == VALID_ROLES

    if access_scope == "role":
        return (
            len(allowed_roles) == 1
            and metadata.get("section") == allowed_roles[0]
        )

    return False
