
"""Prepare and submit the approved KRYPTRION knowledge groups."""

from collections import defaultdict
import logging
import warnings

from langchain_core.documents import Document

from src.classification import ALL_ROLES, validate_document_metadata
from src.ingest import ingest_documents
from src.submission import submit_preprocessed_groups


logger = logging.getLogger(__name__)


class LegacyIngestionDisabledError(RuntimeError):
    """Raised when Phase I pending ingestion is called without explicit opt-in."""


EXPECTED_GROUP_COUNTS = {
    ("shared", "shared"): 37,
    ("role", "soc_analyst"): 30,
    ("role", "security_engineer"): 23,
    ("role", "it_operations"): 19,
    ("role", "super_admin"): 23,
}

EXPECTED_GROUPS = set(EXPECTED_GROUP_COUNTS)


def _get_group_identity(metadata: dict) -> tuple[str, str]:
    """Validate and identify a knowledge group."""

    if not isinstance(metadata, dict):
        raise ValueError("Invalid knowledge metadata.")

    if not validate_document_metadata(metadata):
        raise ValueError("Invalid knowledge classification encountered.")

    scope = metadata["access_scope"]
    roles = metadata["allowed_roles"]

    if scope == "shared":
        if set(roles) != set(ALL_ROLES):
            raise ValueError("Shared knowledge must allow all four roles.")

        return "shared", "shared"

    if scope == "role":
        if len(roles) != 1:
            raise ValueError(
                "Role knowledge must belong to exactly one role."
            )

        return "role", roles[0]

    raise ValueError("Unsupported knowledge access scope.")


def prepare_knowledge_submissions(
    documents: list[Document] | None = None,
) -> list[dict]:
    """Prepare the five approved knowledge groups without database writes."""

    if documents is None:
        documents = ingest_documents()

    if not documents:
        raise ValueError("The approved knowledge corpus is empty.")

    grouped = defaultdict(list)
    classifications = {}

    for document in documents:
        if not isinstance(document, Document):
            raise ValueError(
                "The knowledge corpus contains an invalid document."
            )

        metadata = document.metadata

        identity = _get_group_identity(metadata)

        original_source = metadata.get("source")

        if (
            not isinstance(original_source, str)
            or not original_source.strip()
        ):
            raise ValueError("A knowledge chunk has no valid source.")

        document_type = metadata.get("document_type")

        if (
            not isinstance(document_type, str)
            or not document_type.strip()
        ):
            raise ValueError("A knowledge chunk has no valid document type.")

        key = (identity, original_source)

        classification = {
            "source": original_source,
            "document_type": document_type,
            "access_scope": metadata["access_scope"],
            "allowed_roles": list(metadata["allowed_roles"]),
            "classification_status": "approved",
        }

        if metadata["access_scope"] == "role":
            classification["section"] = metadata["section"]

        if (
            key in classifications
            and classifications[key] != classification
        ):
            raise ValueError(
                "Inconsistent classification within a knowledge group."
            )

        classifications[key] = classification
        grouped[key].append(document)

    submissions = []
    encountered_groups = set()

    for (identity, original_source), group_documents in grouped.items():
        scope, role = identity

        if identity in encountered_groups:
            raise ValueError(
                "Duplicate knowledge group identity encountered."
            )

        encountered_groups.add(identity)

        classification = classifications[
            (identity, original_source)
        ].copy()

        # Keep each role section under an independent registry source.
        # This prevents one role's version from replacing another role's.
        if scope == "role":
            logical_source = f"{original_source}::{role}"
        else:
            logical_source = original_source

        if len(logical_source) > 255:
            raise ValueError(
                "Logical document source exceeds 255 characters."
            )

        classification["source"] = logical_source
        classification["original_source"] = original_source

        submissions.append({
            "source": logical_source,
            "original_source": original_source,
            "classification": classification,
            "documents": group_documents,
            "chunk_count": len(group_documents),
            "group": role,
        })

    # Require exactly the five approved groups.
    if encountered_groups != EXPECTED_GROUPS:
        missing = EXPECTED_GROUPS - encountered_groups
        unexpected = encountered_groups - EXPECTED_GROUPS

        raise ValueError(
            "Knowledge corpus groups do not match the approved manifest. "
            f"Missing groups: {sorted(missing)}. "
            f"Unexpected groups: {sorted(unexpected)}."
        )

    actual_counts = {
        (
            item["classification"]["access_scope"],
            item["group"],
        ): item["chunk_count"]
        for item in submissions
    }

    if actual_counts != EXPECTED_GROUP_COUNTS:
        raise ValueError(
            "Knowledge corpus group counts do not match the approved "
            "manifest. "
            f"Expected: {EXPECTED_GROUP_COUNTS}. "
            f"Actual: {actual_counts}."
        )

    # Verify that each group has the correct source and role classification.
    for item in submissions:
        classification = item["classification"]
        scope = classification["access_scope"]
        role = item["group"]

        if scope == "shared":
            if item["source"] != item["original_source"]:
                raise ValueError("Invalid shared knowledge source.")

            if set(classification["allowed_roles"]) != set(ALL_ROLES):
                raise ValueError(
                    "Shared knowledge must be available to all four roles."
                )

        elif scope == "role":
            expected_source = f"{item['original_source']}::{role}"

            if item["source"] != expected_source:
                raise ValueError("Invalid role-specific knowledge source.")

            if classification["allowed_roles"] != [role]:
                raise ValueError(
                    "Role-specific knowledge has an invalid role assignment."
                )

    return submissions


def preview_knowledge_submissions() -> list[dict]:
    """Return a safe corpus summary without embeddings or database writes."""

    submissions = prepare_knowledge_submissions()

    preview = []

    for item in submissions:
        page_numbers = set()

        for document in item["documents"]:
            page_number = document.metadata.get("page_number")

            if (
                not isinstance(page_number, int)
                or isinstance(page_number, bool)
                or page_number < 1
            ):
                raise ValueError(
                    "A knowledge chunk has an invalid page number."
                )

            page_numbers.add(page_number)

        preview.append({
            "source": item["source"],
            "original_source": item["original_source"],
            "group": item["group"],
            "access_scope": item["classification"]["access_scope"],
            "allowed_roles": item["classification"]["allowed_roles"],
            "chunk_count": item["chunk_count"],
            "page_numbers": sorted(page_numbers),
        })

    return preview


def submit_knowledge_base(
    uploader_id: str,
    *,
    allow_legacy_phase1_pending: bool = False,
) -> list[dict]:
    """Legacy Phase I submission entrypoint (disabled by default in Phase II).

    Phase I ``submit_preprocessed_groups()`` submits five unlinked ``pending``
    rows via ``rag.submit_document()`` without ``file_sha256`` or a
    ``document_releases`` record, which cannot be validated or published via
    the Phase II Super Admin lifecycle. Use
    ``src.pdf_upload.prepare_five_group_release_from_pdfs()`` or
    ``src.pdf_upload.prepare_five_group_release_from_combined_pdfs()`` together
    with ``src.submission.stage_five_group_release()`` instead.
    """
    warnings.warn(
        "submit_knowledge_base() creates legacy Phase I 'pending' documents and "
        "is deprecated/disabled by default in Phase II. Use "
        "stage_five_group_release() or POST /api/v1/admin/releases/upload instead.",
        DeprecationWarning,
        stacklevel=2,
    )
    if not allow_legacy_phase1_pending:
        logger.warning(
            "Blocked legacy submit_knowledge_base() call: Phase I 'pending' "
            "records cannot follow the Phase II draft/validate/publish lifecycle."
        )
        raise LegacyIngestionDisabledError(
            "Legacy submit_knowledge_base() is disabled by default in Phase II "
            "because it creates Phase I 'pending' documents without file_sha256 "
            "or release linkage. Use src.pdf_upload with "
            "src.submission.stage_five_group_release() instead, or pass "
            "allow_legacy_phase1_pending=True explicitly for legacy Phase I usage."
        )

    submissions = prepare_knowledge_submissions()

    return submit_preprocessed_groups(
        submissions=submissions,
        uploader_id=uploader_id,
    )
