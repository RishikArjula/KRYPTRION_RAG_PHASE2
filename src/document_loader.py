
"""PDF document loading for KRYPTRION Phase II."""

import logging
from pathlib import Path

from pypdf import PdfReader
from langchain_core.documents import Document

logger = logging.getLogger(__name__)


def load_pdf(file_path: Path) -> list[Document]:
    """Load non-empty PDF pages while preserving page metadata."""

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(
            f"PDF file not found: {file_path}"
        )

    if not file_path.is_file():
        raise ValueError(
            f"Expected a PDF file, received: {file_path}"
        )

    if file_path.suffix.lower() != ".pdf":
        raise ValueError(
            f"Unsupported document format: {file_path.suffix}"
        )

    try:
        reader = PdfReader(str(file_path))

        if reader.is_encrypted:
            raise ValueError("Encrypted PDF files are not supported.")

        valid_pages = []

        for page_index, pdf_page in enumerate(reader.pages):
            page_content = pdf_page.extract_text() or ""

            if not page_content.strip():
                continue

            page_number = page_index + 1

            document = Document(
                page_content=page_content,
                metadata={
                    "source": file_path.name,
                    "page": page_index,
                    "page_number": page_number,
                },
            )

            valid_pages.append(document)

    except ValueError:
        raise

    except Exception as error:
        logger.error(
            "PDF loading failed for %s: %s",
            file_path.name,
            type(error).__name__,
        )
        raise RuntimeError(
            f"Failed to load PDF: {file_path.name}"
        ) from error

    if not valid_pages:
        raise ValueError(
            f"No readable text was found in: {file_path.name}"
        )

    return valid_pages
