
from langchain_core.documents import Document

from src.access_control import (
    authorize_user,
    can_access_document
)

from src.prompts import build_rag_prompt


if __name__ == "__main__":

    print("\nKRYPTRION Security Components Test")

    # Test account authorization
    role = authorize_user(
        "soc_analyst",
        "approved"
    )

    print(f"Authorized role: {role}")

    # Create a sample SOC Analyst document
    document = Document(
        page_content="A security alert requires investigation.",
        metadata={
            "source": "test_document.pdf",
            "page": 1,
            "access_scope": "role",
            "allowed_roles": ["soc_analyst"],
            "classification_status": "approved"
        }
    )

    # Test role-based access
    access_result = can_access_document(
        "soc_analyst",
        document.metadata
    )

    print(f"SOC access: {access_result}")

    denied_result = can_access_document(
        "it_operations",
        document.metadata
    )

    print(f"IT Operations access: {denied_result}")

    # Test prompt construction
    prompt = build_rag_prompt(
        "How should a security alert be investigated?",
        [document],
        "soc_analyst"
    )

    print("\nPrompt construction successful.")
    print(f"Prompt length: {len(prompt)} characters")

    print("\nAll security component tests completed.")
