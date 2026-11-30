
"""Approved PDF ingestion with page-level role isolation."""

import hashlib
import re

from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter

from src.classification import (
    APPROVED_DOCUMENTS,
    ROLE_SECTION_DOCUMENTS,
    get_document_classification,
    get_role_section_classification,
    validate_document_metadata,
)
from src.config import settings
from src.document_loader import load_pdf


ROLE_MARKER_PATTERN = re.compile(
    r"\[ROLE_SECTION_(START|END):\s*"
    r"(soc_analyst|security_engineer|it_operations|super_admin)\s*\]"
)

PHYSICAL_PDF_FILENAMES = {
    "Cybersecurity_Knowledge_Base_RAG_V2.pdf":
        "Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
    "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf":
        "KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf",
}


def _validate_page_number(page: Document, filename: str) -> int:
    page_number = page.metadata.get("page_number")

    if (
        isinstance(page_number, bool)
        or not isinstance(page_number, int)
        or page_number < 1
    ):
        raise ValueError(f"Invalid PDF page number in {filename}.")

    return page_number


def _load_shared_documents() -> list[Document]:
    data_path = settings.shared_data_path

    if not data_path.is_dir():
        raise FileNotFoundError(
            f"Shared data directory not found: {data_path}"
        )

    documents = []

    for filename, classification in APPROVED_DOCUMENTS.items():
        physical_filename = PHYSICAL_PDF_FILENAMES.get(filename, filename)
        pdf_path = data_path / physical_filename

        if not pdf_path.is_file():
            raise FileNotFoundError(
                f"Approved shared document is missing: {filename}"
            )

        registered = get_document_classification(filename)
        if registered.get("classification_status") != "approved":
            raise PermissionError(f"Document is not approved: {filename}")

        pages = load_pdf(pdf_path)

        for page in pages:
            page_number = _validate_page_number(page, filename)
            page.metadata.update(classification)
            page.metadata["page_number"] = page_number

            if not validate_document_metadata(page.metadata):
                raise ValueError(
                    f"Invalid shared metadata: {filename}, page {page_number}"
                )

        documents.extend(pages)
        print(f"Loaded {len(pages)} shared pages from {physical_filename}")

    return documents


def _extract_role_pages(
    pages: list[Document],
    filename: str,
) -> list[Document]:
    """Extract role content strictly between its matching section markers."""

    sections = ROLE_SECTION_DOCUMENTS.get(filename)
    if not sections:
        raise ValueError(f"No role sections registered for {filename}")

    expected_roles = list(sections)
    marker_counts = {
        (kind, role): 0
        for role in expected_roles
        for kind in ("START", "END")
    }

    active_role = None
    next_role_index = 0
    extracted = []

    for page in pages:
        page_number = _validate_page_number(page, filename)
        content = page.page_content
        matches = list(ROLE_MARKER_PATTERN.finditer(content))
        cursor = 0

        def add_role_segment(segment: str, role: str | None) -> None:
            segment = segment.strip()
            if not segment or role is None:
                return

            classification = get_role_section_classification(
                filename,
                role,
                page_number,
            )

            isolated = Document(
                page_content=segment,
                metadata=dict(page.metadata),
            )
            isolated.metadata.update(classification)
            isolated.metadata["page_number"] = page_number

            if not validate_document_metadata(isolated.metadata):
                raise ValueError(
                    f"Invalid role metadata: {filename}, page {page_number}"
                )

            extracted.append(isolated)

        for match in matches:
            add_role_segment(content[cursor:match.start()], active_role)
            cursor = match.end()

            marker_type, marker_role = match.groups()
            marker_counts[(marker_type, marker_role)] += 1

            if marker_type == "START":
                if active_role is not None:
                    raise ValueError(
                        f"Nested role marker in {filename}, page {page_number}"
                    )

                if next_role_index >= len(expected_roles):
                    raise ValueError(
                        f"Unexpected extra role section in {filename}"
                    )

                expected_role = expected_roles[next_role_index]
                if marker_role != expected_role:
                    raise ValueError(
                        f"Role sections out of order: expected {expected_role}, "
                        f"found {marker_role}"
                    )

                expected_start = sections[marker_role]["start_page"]
                if page_number != expected_start:
                    raise ValueError(
                        f"{marker_role} must start on page {expected_start}; "
                        f"found page {page_number}"
                    )

                active_role = marker_role

            else:
                if active_role != marker_role:
                    raise ValueError(
                        f"Unmatched END marker for {marker_role} "
                        f"in {filename}, page {page_number}"
                    )

                expected_end = sections[marker_role]["end_page"]
                if page_number != expected_end:
                    raise ValueError(
                        f"{marker_role} must end on page {expected_end}; "
                        f"found page {page_number}"
                    )

                active_role = None
                next_role_index += 1

        add_role_segment(content[cursor:], active_role)

    if active_role is not None:
        raise ValueError(
            f"Unclosed role section in {filename}: {active_role}"
        )

    if next_role_index != len(expected_roles):
        raise ValueError(
            f"Not all registered role sections were found in {filename}"
        )

    for role in expected_roles:
        for marker_type in ("START", "END"):
            if marker_counts[(marker_type, role)] != 1:
                raise ValueError(
                    f"Expected exactly one {marker_type} marker for "
                    f"{role} in {filename}"
                )

    return extracted


def _load_role_section_documents() -> list[Document]:
    data_path = settings.role_data_path

    if not data_path.is_dir():
        raise FileNotFoundError(
            f"Role data directory not found: {data_path}"
        )

    documents = []

    for filename in ROLE_SECTION_DOCUMENTS:
        physical_filename = PHYSICAL_PDF_FILENAMES.get(filename, filename)
        pdf_path = data_path / physical_filename

        if not pdf_path.is_file():
            raise FileNotFoundError(
                f"Role knowledge PDF is missing: {filename}"
            )

        pages = load_pdf(pdf_path)
        role_pages = _extract_role_pages(pages, filename)

        documents.extend(role_pages)
        print(
            f"Loaded {len(role_pages)} isolated role pages from {physical_filename}"
        )

    return documents


def load_approved_documents() -> list[Document]:
    """Load approved shared content and marker-validated role sections."""

    documents = _load_shared_documents()
    documents.extend(_load_role_section_documents())

    if not documents:
        raise ValueError("No approved documents were loaded.")

    return documents


def split_documents(documents: list[Document]) -> list[Document]:
    """Split each page separately to preserve source and role boundaries."""

    if not documents:
        raise ValueError("No documents were provided for splitting.")

    splitter = RecursiveCharacterTextSplitter(
        chunk_size=settings.CHUNK_SIZE,
        chunk_overlap=settings.CHUNK_OVERLAP,
        separators=["\n\n", "\n", ". ", " ", ""],
    )

    chunks = []
    page_chunk_counts = {}

    for document_index, document in enumerate(documents):
        if not validate_document_metadata(document.metadata):
            raise ValueError(
                f"Invalid classification metadata on input page {document_index}"
            )

        source = document.metadata["source"]
        page_number = document.metadata["page_number"]
        page_key = (source, page_number)

        page_chunks = splitter.split_documents([document])

        for chunk in page_chunks:
            if not validate_document_metadata(chunk.metadata):
                raise ValueError(
                    f"Invalid metadata while splitting {source}, page {page_number}"
                )

            chunk_index = page_chunk_counts.get(page_key, 0)
            page_chunk_counts[page_key] = chunk_index + 1

            chunk.metadata.update({
                "page_number": page_number,
                "chunk_index": chunk_index,
                "content_hash": hashlib.sha256(
                    chunk.page_content.encode("utf-8")
                ).hexdigest(),
                "embedding_model": settings.EMBEDDING_MODEL,
                "embedding_dimensions": settings.EMBEDDING_DIMENSIONS,
            })

            chunks.append(chunk)

    print(f"Total document chunks created: {len(chunks)}")
    return chunks


def ingest_documents() -> list[Document]:
    """Preprocess approved content locally; does not write to Supabase."""

    print("\nStarting approved document preprocessing...")

    documents = load_approved_documents()
    chunks = split_documents(documents)

    print("\nDocument preprocessing completed.")
    print(f"Pages loaded: {len(documents)}")
    print(f"Chunks created: {len(chunks)}")

    return chunks
if __name__ == "__main__":
    ingest_documents()