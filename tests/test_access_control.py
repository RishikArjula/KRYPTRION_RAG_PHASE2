
"""Unit tests for KRYPTRION Phase II role-based access control."""

from types import SimpleNamespace

import pytest

from src.access_control import (
    VALID_ROLES,
    authorize_user,
    can_access_document,
    filter_authorized_documents,
    normalize_role,
    validate_account_status,
    validate_user_role,
)


ROLES = [
    "soc_analyst",
    "security_engineer",
    "it_operations",
    "super_admin",
]


def make_metadata(scope, roles, status="approved"):
    return {
        "classification_status": status,
        "access_scope": scope,
        "allowed_roles": roles,
    }


def make_document(metadata):
    return SimpleNamespace(metadata=metadata)


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        ("soc_analyst", "soc_analyst"),
        ("security_engineer", "security_engineer"),
        ("it_operations", "it_operations"),
        ("super_admin", "super_admin"),
        (" SOC_ANALYST ", "soc_analyst"),
        (" SUPER_ADMIN ", "super_admin"),
    ],
)
def test_normalize_role_accepts_valid_roles(role, expected):
    assert normalize_role(role) == expected


@pytest.mark.parametrize(
    "role",
    [
        None,
        123,
        True,
        "",
        "unknown_role",
        "admin",
        "soc",
        "security",
        "superadmin",
    ],
)
def test_normalize_role_rejects_invalid_roles(role):
    assert normalize_role(role) is None


@pytest.mark.parametrize("role", ROLES)
def test_validate_user_role_accepts_all_supported_roles(role):
    assert validate_user_role(role) is True


@pytest.mark.parametrize(
    "role",
    [None, "", "unknown_role", 123],
)
def test_validate_user_role_rejects_unsupported_roles(role):
    assert validate_user_role(role) is False


@pytest.mark.parametrize(
    "status",
    ["approved", " APPROVED ", "Approved"],
)
def test_validate_account_status_accepts_approved(status):
    assert validate_account_status(status) is True


@pytest.mark.parametrize(
    "status",
    [
        None,
        "",
        "pending",
        "rejected",
        "suspended",
        "disabled",
        "active",
        123,
        True,
    ],
)
def test_validate_account_status_rejects_unapproved(status):
    assert validate_account_status(status) is False


@pytest.mark.parametrize("role", ROLES)
def test_authorize_user_accepts_approved_accounts(role):
    assert authorize_user(role, "approved") == role


@pytest.mark.parametrize(
    ("role", "status"),
    [
        ("soc_analyst", "pending"),
        ("security_engineer", "rejected"),
        ("it_operations", "suspended"),
        ("super_admin", "disabled"),
        ("unknown_role", "approved"),
        (None, "approved"),
    ],
)
def test_authorize_user_rejects_invalid_account_or_role(role, status):
    with pytest.raises(PermissionError):
        authorize_user(role, status)


@pytest.mark.parametrize("role", ROLES)
def test_every_role_can_access_valid_shared_knowledge(role):
    metadata = make_metadata("shared", ROLES)

    assert can_access_document(role, metadata) is True


@pytest.mark.parametrize("owner_role", ROLES)
def test_role_specific_knowledge_is_accessible_only_to_owner(owner_role):
    metadata = make_metadata("role", [owner_role])

    for requesting_role in ROLES:
        assert can_access_document(
            requesting_role,
            metadata,
        ) is (requesting_role == owner_role)


@pytest.mark.parametrize(
    ("requesting_role", "allowed_roles"),
    [
        ("soc_analyst", ["security_engineer"]),
        ("soc_analyst", ["it_operations"]),
        ("soc_analyst", ["super_admin"]),
        ("security_engineer", ["soc_analyst"]),
        ("security_engineer", ["it_operations"]),
        ("security_engineer", ["super_admin"]),
        ("it_operations", ["soc_analyst"]),
        ("it_operations", ["security_engineer"]),
        ("it_operations", ["super_admin"]),
        ("super_admin", ["soc_analyst"]),
        ("super_admin", ["security_engineer"]),
        ("super_admin", ["it_operations"]),
    ],
)
def test_operational_and_admin_role_boundaries(
    requesting_role,
    allowed_roles,
):
    metadata = make_metadata("role", allowed_roles)

    assert can_access_document(requesting_role, metadata) is False


def test_super_admin_cannot_access_soc_analyst_knowledge():
    metadata = make_metadata("role", ["soc_analyst"])

    assert can_access_document("super_admin", metadata) is False


def test_super_admin_cannot_access_security_engineer_knowledge():
    metadata = make_metadata("role", ["security_engineer"])

    assert can_access_document("super_admin", metadata) is False


def test_super_admin_cannot_access_it_operations_knowledge():
    metadata = make_metadata("role", ["it_operations"])

    assert can_access_document("super_admin", metadata) is False


def test_super_admin_can_access_its_own_governance_knowledge():
    metadata = make_metadata("role", ["super_admin"])

    assert can_access_document("super_admin", metadata) is True


@pytest.mark.parametrize(
    "status",
    [
        "pending",
        "rejected",
        "unclassified",
        "restricted",
        "deactivated",
        "retired",
        "",
        None,
    ],
)
@pytest.mark.parametrize("role", ROLES)
def test_unapproved_or_inactive_classification_is_denied(status, role):
    metadata = make_metadata(
        "shared",
        ROLES,
        status=status,
    )

    assert can_access_document(role, metadata) is False


@pytest.mark.parametrize(
    "metadata",
    [
        None,
        [],
        "invalid",
        123,
    ],
)
def test_invalid_metadata_is_denied(metadata):
    assert can_access_document("soc_analyst", metadata) is False


@pytest.mark.parametrize(
    "scope",
    [
        None,
        "",
        "GLOBAL",
        "admin",
        "operational",
        "unknown",
    ],
)
def test_invalid_access_scope_is_denied(scope):
    metadata = make_metadata(scope, ROLES)

    assert can_access_document("soc_analyst", metadata) is False


@pytest.mark.parametrize(
    "allowed_roles",
    [
        None,
        [],
        (),
        "soc_analyst",
        "all",
        123,
    ],
)
def test_invalid_allowed_roles_type_is_denied(allowed_roles):
    metadata = make_metadata("shared", allowed_roles)

    assert can_access_document("soc_analyst", metadata) is False


@pytest.mark.parametrize(
    "allowed_roles",
    [
        ["soc_analyst", "unknown_role"],
        ["soc_analyst", "admin"],
        ["super_admin", "administrator"],
    ],
)
def test_unknown_role_in_permission_list_denies_access(allowed_roles):
    metadata = make_metadata("shared", allowed_roles)

    assert can_access_document("soc_analyst", metadata) is False


@pytest.mark.parametrize(
    "allowed_roles",
    [
        ["soc_analyst"],
        ["soc_analyst", "security_engineer"],
        ["soc_analyst", "it_operations"],
        ["soc_analyst", "super_admin"],
    ],
)
def test_shared_knowledge_requires_all_four_roles(allowed_roles):
    metadata = make_metadata("shared", allowed_roles)

    assert can_access_document("soc_analyst", metadata) is False


@pytest.mark.parametrize(
    "allowed_roles",
    [
        ROLES[:3],
        ROLES[1:],
        ROLES[:2],
    ],
)
def test_shared_knowledge_rejects_incomplete_role_sets(allowed_roles):
    metadata = make_metadata("shared", allowed_roles)

    for role in ROLES:
        assert can_access_document(role, metadata) is False


@pytest.mark.parametrize(
    "allowed_roles",
    [
        ["soc_analyst", "security_engineer"],
        ["soc_analyst", "it_operations"],
        ["soc_analyst", "super_admin"],
        ROLES,
    ],
)
def test_role_scope_rejects_multiple_role_assignments(allowed_roles):
    metadata = make_metadata("role", allowed_roles)

    for role in ROLES:
        assert can_access_document(role, metadata) is False


def test_invalid_requesting_role_is_denied():
    metadata = make_metadata("shared", ROLES)

    assert can_access_document("unknown_role", metadata) is False


def test_filter_authorized_documents_keeps_only_authorized_content():
    shared = make_document(make_metadata("shared", ROLES))
    soc = make_document(make_metadata("role", ["soc_analyst"]))
    security = make_document(
        make_metadata("role", ["security_engineer"])
    )
    it = make_document(make_metadata("role", ["it_operations"]))
    admin = make_document(make_metadata("role", ["super_admin"]))

    documents = [shared, soc, security, it, admin]

    assert filter_authorized_documents(
        documents,
        "soc_analyst",
    ) == [shared, soc]

    assert filter_authorized_documents(
        documents,
        "security_engineer",
    ) == [shared, security]

    assert filter_authorized_documents(
        documents,
        "it_operations",
    ) == [shared, it]

    assert filter_authorized_documents(
        documents,
        "super_admin",
    ) == [shared, admin]


def test_filter_authorized_documents_excludes_unapproved_content():
    shared = make_document(make_metadata("shared", ROLES))
    pending = make_document(
        make_metadata("shared", ROLES, status="pending")
    )
    deactivated = make_document(
        make_metadata("shared", ROLES, status="deactivated")
    )

    result = filter_authorized_documents(
        [shared, pending, deactivated],
        "soc_analyst",
    )

    assert result == [shared]


def test_filter_authorized_documents_excludes_missing_metadata():
    valid = make_document(make_metadata("shared", ROLES))
    invalid = SimpleNamespace()

    result = filter_authorized_documents(
        [valid, invalid],
        "soc_analyst",
    )

    assert result == [valid]


def test_filter_authorized_documents_rejects_invalid_requesting_role():
    documents = [
        make_document(make_metadata("shared", ROLES))
    ]

    with pytest.raises(PermissionError):
        filter_authorized_documents(documents, "unknown_role")


def test_filter_authorized_documents_returns_empty_for_no_matches():
    soc = make_document(make_metadata("role", ["soc_analyst"]))

    result = filter_authorized_documents(
        [soc],
        "super_admin",
    )

    assert result == []


def test_valid_roles_contains_exactly_four_project_roles():
    assert VALID_ROLES == {
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    }
