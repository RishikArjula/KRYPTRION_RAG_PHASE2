
"""
Role-based document access control for KRYPTRION Phase II.
"""


VALID_ROLES = {
    "soc_analyst",
    "security_engineer",
    "it_operations",
    "super_admin",
}

VALID_ACCESS_SCOPES = {
    "shared",
    "role",
}


def normalize_role(role):
    """Return a normalized role or None if unsupported."""

    if not isinstance(role, str):
        return None

    normalized_role = role.strip().lower()

    if normalized_role not in VALID_ROLES:
        return None

    return normalized_role


def validate_user_role(role):
    """Check whether a role is supported."""

    return normalize_role(role) is not None


def validate_account_status(status):
    """Allow access only to approved accounts."""

    if not isinstance(status, str):
        return False

    return status.strip().lower() == "approved"


def authorize_user(user_role, account_status):
    """
    Authorize an account using trusted server-side profile data.

    Never pass frontend-supplied role or status directly here.
    """

    if not validate_account_status(account_status):
        raise PermissionError(
            "Your KRYPTRION account is not approved."
        )

    normalized_role = normalize_role(user_role)

    if normalized_role is None:
        raise PermissionError(
            "Your account does not have a valid KRYPTRION role."
        )

    return normalized_role


def can_access_document(user_role, metadata):
    """Determine whether a role can access a document chunk."""

    normalized_role = normalize_role(user_role)

    if normalized_role is None:
        return False

    if not isinstance(metadata, dict):
        return False

    if metadata.get("classification_status") != "approved":
        return False

    # Reject explicitly inactive chunks.
    # Missing is_active is allowed for pre-submission validation.
    if "is_active" in metadata and metadata.get("is_active") is not True:
        return False

    access_scope = metadata.get("access_scope")

    if access_scope not in VALID_ACCESS_SCOPES:
        return False

    allowed_roles = metadata.get("allowed_roles")

    if not isinstance(allowed_roles, list) or not allowed_roles:
        return False

    normalized_allowed_roles = set()

    for role in allowed_roles:
        normalized_allowed_role = normalize_role(role)

        if normalized_allowed_role is None:
            return False

        normalized_allowed_roles.add(normalized_allowed_role)

    if normalized_role not in normalized_allowed_roles:
        return False

    if access_scope == "shared":
        return normalized_allowed_roles == VALID_ROLES

    if access_scope == "role":
        return normalized_allowed_roles == {normalized_role}

    return False


def filter_authorized_documents(documents, user_role):
    """Return only documents authorized for the supplied role."""

    normalized_role = normalize_role(user_role)

    if normalized_role is None:
        raise PermissionError("Invalid user role.")

    authorized_documents = []

    for document in documents:
        metadata = getattr(document, "metadata", None)

        if can_access_document(normalized_role, metadata):
            authorized_documents.append(document)

    return authorized_documents
