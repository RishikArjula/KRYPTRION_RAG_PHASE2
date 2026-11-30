"""Secure PDF validation, canonical group extraction, and staging preparation."""

from dataclasses import dataclass
import hashlib
from io import BytesIO
from pathlib import Path, PurePosixPath, PureWindowsPath

from langchain_core.documents import Document
from pypdf import PdfReader

from src.classification import ALL_ROLES, validate_document_metadata
from src.ingest import ROLE_MARKER_PATTERN, split_documents
from src.submission import _build_submission_payload


CANONICAL_GROUPS = (
    "shared",
    "soc_analyst",
    "security_engineer",
    "it_operations",
    "super_admin",
)

ROLE_ONLY_GROUPS = (
    "soc_analyst",
    "security_engineer",
    "it_operations",
    "super_admin",
)

MAX_PDF_BYTES = 25 * 1024 * 1024
MAX_PDF_PAGES = 500
MAX_CHUNKS_PER_DOCUMENT = 2000
MAX_SOURCE_LENGTH = 255
DEFAULT_SHARED_DOCUMENT_TYPE = "policy"
DEFAULT_ROLE_DOCUMENT_TYPE = "procedure"


class PdfValidationError(ValueError):
    """Raised when an uploaded PDF fails structural, security, or content checks."""


@dataclass(frozen=True)
class ValidatedPdf:
    """Validated in-memory PDF content and page documents."""

    filename: str
    file_sha256: str
    size_bytes: int
    page_count: int
    pages: list[Document]


def sanitize_pdf_filename(filename: str) -> str:
    """Validate and return a safe `.pdf` basename with no traversal segments."""
    if not isinstance(filename, str) or not filename.strip():
        raise PdfValidationError("Filename must be a non-empty string.")

    cleaned = filename.strip()
    if "\x00" in cleaned or "/" in cleaned or "\\" in cleaned:
        raise PdfValidationError(
            "Filename must be a basename without directory separators."
        )

    posix_name = PurePosixPath(cleaned).name
    win_name = PureWindowsPath(cleaned).name
    basename = Path(cleaned).name
    if basename != cleaned or posix_name != cleaned or win_name != cleaned:
        raise PdfValidationError("Filename contains invalid path components.")

    if cleaned in {".", ".."} or ".." in cleaned:
        raise PdfValidationError("Filename must not contain path traversal.")

    if not cleaned.lower().endswith(".pdf"):
        raise PdfValidationError("Only .pdf files are supported.")

    if len(cleaned) > MAX_SOURCE_LENGTH:
        raise PdfValidationError(
            f"Filename exceeds maximum length of {MAX_SOURCE_LENGTH} characters."
        )

    return cleaned


def build_group_classification(
    *,
    group_key: str,
    source: str,
    document_type: str | None = None,
) -> dict:
    """Build and validate canonical classification metadata for a group."""
    if group_key not in CANONICAL_GROUPS:
        raise PdfValidationError(
            f"Unsupported canonical group: {group_key!r}."
        )

    safe_source = source.strip() if isinstance(source, str) else ""
    if not safe_source or len(safe_source) > MAX_SOURCE_LENGTH:
        raise PdfValidationError("Source name is invalid.")

    resolved_type = (
        document_type.strip()
        if isinstance(document_type, str) and document_type.strip()
        else (
            DEFAULT_SHARED_DOCUMENT_TYPE
            if group_key == "shared"
            else DEFAULT_ROLE_DOCUMENT_TYPE
        )
    )

    if group_key == "shared":
        classification = {
            "source": safe_source,
            "document_type": resolved_type,
            "access_scope": "shared",
            "allowed_roles": sorted(ALL_ROLES),
            "classification_status": "approved",
        }
    else:
        classification = {
            "source": safe_source,
            "document_type": resolved_type,
            "access_scope": "role",
            "allowed_roles": [group_key],
            "classification_status": "approved",
            "section": group_key,
        }

    if not validate_document_metadata(classification):
        raise PdfValidationError(
            f"Invalid classification metadata for group {group_key!r}."
        )

    return classification


def validate_and_extract_pdf_bytes(
    *,
    filename: str,
    raw_bytes: bytes,
    max_bytes: int = MAX_PDF_BYTES,
    max_pages: int = MAX_PDF_PAGES,
) -> ValidatedPdf:
    """Validate raw PDF bytes (signature, size, structure, encryption, text) in memory."""
    safe_filename = sanitize_pdf_filename(filename)

    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise PdfValidationError("PDF payload must be raw bytes.")

    payload = bytes(raw_bytes)
    size_bytes = len(payload)
    if size_bytes == 0:
        raise PdfValidationError(f"Uploaded PDF '{safe_filename}' is empty.")

    if size_bytes > max_bytes:
        raise PdfValidationError(
            f"Uploaded PDF '{safe_filename}' exceeds max size of {max_bytes} bytes."
        )

    if not payload.startswith(b"%PDF-"):
        raise PdfValidationError(
            f"Uploaded file '{safe_filename}' lacks a valid %PDF- file signature."
        )

    file_sha256 = hashlib.sha256(payload).hexdigest()

    try:
        reader = PdfReader(BytesIO(payload), strict=False)
    except Exception as error:
        raise PdfValidationError(
            f"Uploaded PDF '{safe_filename}' is malformed or unreadable."
        ) from error

    if reader.is_encrypted:
        raise PdfValidationError(
            f"Uploaded PDF '{safe_filename}' is encrypted and cannot be processed."
        )

    try:
        page_count = len(reader.pages)
    except Exception as error:
        raise PdfValidationError(
            f"Failed to read page tree for '{safe_filename}'."
        ) from error

    if page_count == 0:
        raise PdfValidationError(
            f"Uploaded PDF '{safe_filename}' contains zero pages."
        )

    if page_count > max_pages:
        raise PdfValidationError(
            f"Uploaded PDF '{safe_filename}' exceeds max page limit ({max_pages})."
        )

    pages: list[Document] = []
    for page_index, pdf_page in enumerate(reader.pages):
        try:
            text = (pdf_page.extract_text() or "").strip()
        except Exception as error:
            raise PdfValidationError(
                f"Failed to extract text from page {page_index + 1} of '{safe_filename}'."
            ) from error

        if not text:
            continue

        pages.append(
            Document(
                page_content=text,
                metadata={
                    "source": safe_filename,
                    "page": page_index,
                    "page_number": page_index + 1,
                },
            )
        )

    if not pages:
        raise PdfValidationError(
            f"Uploaded PDF '{safe_filename}' contains no extractable text."
        )

    return ValidatedPdf(
        filename=safe_filename,
        file_sha256=file_sha256,
        size_bytes=size_bytes,
        page_count=page_count,
        pages=pages,
    )


def prepare_single_pdf_submission(
    *,
    filename: str,
    raw_bytes: bytes,
    group_key: str,
    source: str | None = None,
    document_type: str | None = None,
) -> dict:
    """Validate one uploaded PDF, split into chunks, embed, and return a staging payload."""
    validated = validate_and_extract_pdf_bytes(
        filename=filename,
        raw_bytes=raw_bytes,
    )
    resolved_source = (
        source.strip()
        if isinstance(source, str) and source.strip()
        else validated.filename
    )
    if len(resolved_source) > MAX_SOURCE_LENGTH:
        raise PdfValidationError(
            f"Source name exceeds {MAX_SOURCE_LENGTH} characters."
        )

    classification = build_group_classification(
        group_key=group_key,
        source=resolved_source,
        document_type=document_type,
    )

    scoped_pages = [
        Document(
            page_content=page.page_content,
            metadata={
                **page.metadata,
                "source": resolved_source,
                **classification,
            },
        )
        for page in validated.pages
    ]

    chunks = split_documents(scoped_pages)
    if not chunks:
        raise PdfValidationError(
            f"Uploaded PDF '{validated.filename}' produced zero chunks after splitting."
        )

    if len(chunks) > MAX_CHUNKS_PER_DOCUMENT:
        raise PdfValidationError(
            f"Uploaded PDF '{validated.filename}' exceeds chunk limit ({MAX_CHUNKS_PER_DOCUMENT})."
        )

    payload = _build_submission_payload(
        source=resolved_source,
        documents=chunks,
        classification=classification,
    )

    return {
        "group_key": group_key,
        "source": payload["source"],
        "document_type": payload["document_type"],
        "access_scope": payload["access_scope"],
        "allowed_roles": payload["allowed_roles"],
        "content_hash": payload["document_hash"],
        "file_sha256": validated.file_sha256,
        "size_bytes": validated.size_bytes,
        "page_count": validated.page_count,
        "classification": payload["classification"],
        "chunks": payload["chunks"],
    }


def extract_dynamic_role_sections(
    validated_pdf: ValidatedPdf,
    *,
    document_type: str | None = None,
) -> dict[str, list[Document]]:
    """Extract all 4 canonical role sections using strict START/END section markers."""
    sections_by_role: dict[str, list[Document]] = {
        role: [] for role in ROLE_ONLY_GROUPS
    }
    marker_counts: dict[tuple[str, str], int] = {
        (kind, role): 0
        for role in ROLE_ONLY_GROUPS
        for kind in ("START", "END")
    }
    active_role: str | None = None

    for page in validated_pdf.pages:
        page_number = int(page.metadata["page_number"])
        content = page.page_content
        matches = list(ROLE_MARKER_PATTERN.finditer(content))
        cursor = 0

        def _append_segment(segment: str, role: str | None) -> None:
            cleaned = segment.strip()
            if not cleaned or role is None:
                return
            source_name = f"{validated_pdf.filename}#{role}"
            classification = build_group_classification(
                group_key=role,
                source=source_name,
                document_type=document_type,
            )
            doc = Document(
                page_content=cleaned,
                metadata={
                    **page.metadata,
                    **classification,
                    "page_number": page_number,
                },
            )
            sections_by_role[role].append(doc)

        for match in matches:
            _append_segment(content[cursor:match.start()], active_role)
            cursor = match.end()

            marker_type, marker_role = match.groups()
            if (marker_type, marker_role) not in marker_counts:
                raise PdfValidationError(
                    f"Unsupported role marker '{marker_role}' on page {page_number}."
                )

            marker_counts[(marker_type, marker_role)] += 1

            if marker_type == "START":
                if active_role is not None:
                    raise PdfValidationError(
                        f"Nested role marker '{marker_role}' inside '{active_role}' on page {page_number}."
                    )
                if marker_counts[("START", marker_role)] > 1:
                    raise PdfValidationError(
                        f"Duplicate START marker for '{marker_role}' on page {page_number}."
                    )
                active_role = marker_role
            else:
                if active_role != marker_role:
                    raise PdfValidationError(
                        f"Unmatched END marker for '{marker_role}' on page {page_number}."
                    )
                active_role = None

        _append_segment(content[cursor:], active_role)

    if active_role is not None:
        raise PdfValidationError(
            f"Unclosed role section '{active_role}' in '{validated_pdf.filename}'."
        )

    for role in ROLE_ONLY_GROUPS:
        for kind in ("START", "END"):
            if marker_counts[(kind, role)] != 1:
                raise PdfValidationError(
                    f"Missing or duplicate {kind} marker for canonical role '{role}'."
                )
        if not sections_by_role[role]:
            raise PdfValidationError(
                f"Role section '{role}' in '{validated_pdf.filename}' contains no text."
            )

    return sections_by_role


def prepare_five_group_release_from_pdfs(
    *,
    group_files: dict[str, tuple[str, bytes]],
    document_types: dict[str, str] | None = None,
) -> list[dict]:
    """Validate and prepare all 5 canonical groups for an atomic five-group release."""
    provided_keys = set(group_files.keys())
    expected_keys = set(CANONICAL_GROUPS)
    if provided_keys != expected_keys:
        missing = sorted(expected_keys - provided_keys)
        extra = sorted(provided_keys - expected_keys)
        raise PdfValidationError(
            f"Five-group release requires exact canonical groups. missing={missing}, extra={extra}."
        )

    doc_types = document_types or {}
    prepared_items: list[dict] = []
    seen_sources: set[str] = set()

    for group_key in CANONICAL_GROUPS:
        filename, raw_bytes = group_files[group_key]
        item = prepare_single_pdf_submission(
            filename=filename,
            raw_bytes=raw_bytes,
            group_key=group_key,
            source=None,
            document_type=doc_types.get(group_key),
        )
        if item["source"] in seen_sources:
            raise PdfValidationError(
                f"Duplicate source filename '{item['source']}' across release groups."
            )
        seen_sources.add(item["source"])
        prepared_items.append(item)

    return prepared_items


def prepare_five_group_release_from_combined_pdfs(
    *,
    shared_filename: str,
    shared_bytes: bytes,
    role_filename: str,
    role_bytes: bytes,
    shared_document_type: str | None = None,
    role_document_type: str | None = None,
) -> list[dict]:
    """Prepare a 5-group release from a shared PDF and a marker-delimited role PDF."""
    shared_item = prepare_single_pdf_submission(
        filename=shared_filename,
        raw_bytes=shared_bytes,
        group_key="shared",
        source=None,
        document_type=shared_document_type,
    )

    validated_role_pdf = validate_and_extract_pdf_bytes(
        filename=role_filename,
        raw_bytes=role_bytes,
    )
    max_role_suffix_len = max(len(f"#{role}") for role in ROLE_ONLY_GROUPS)
    if len(validated_role_pdf.filename) + max_role_suffix_len > MAX_SOURCE_LENGTH:
        raise PdfValidationError(
            "Role PDF filename is too long when combined with canonical role section suffixes."
        )
    role_sections = extract_dynamic_role_sections(
        validated_role_pdf,
        document_type=role_document_type,
    )

    prepared_items: list[dict] = [shared_item]
    for role in ROLE_ONLY_GROUPS:
        source_name = f"{validated_role_pdf.filename}#{role}"
        classification = build_group_classification(
            group_key=role,
            source=source_name,
            document_type=role_document_type,
        )
        chunks = split_documents(role_sections[role])
        if not chunks:
            raise PdfValidationError(
                f"Role section '{role}' produced zero chunks after splitting."
            )
        if len(chunks) > MAX_CHUNKS_PER_DOCUMENT:
            raise PdfValidationError(
                f"Role section '{role}' exceeds chunk limit ({MAX_CHUNKS_PER_DOCUMENT})."
            )

        payload = _build_submission_payload(
            source=source_name,
            documents=chunks,
            classification=classification,
        )
        # Distinct virtual file hash per section so unique file_sha256 indexes stay deterministic and conflict-free.
        section_sha = hashlib.sha256(
            f"{validated_role_pdf.file_sha256}:{role}".encode("utf-8")
        ).hexdigest()

        prepared_items.append(
            {
                "group_key": role,
                "source": payload["source"],
                "document_type": payload["document_type"],
                "access_scope": payload["access_scope"],
                "allowed_roles": payload["allowed_roles"],
                "content_hash": payload["document_hash"],
                "file_sha256": section_sha,
                "size_bytes": validated_role_pdf.size_bytes,
                "page_count": validated_role_pdf.page_count,
                "classification": payload["classification"],
                "chunks": payload["chunks"],
            }
        )

    return prepared_items
