import pytest
from langchain_core.documents import Document

import src.rag_pipeline as rag_pipeline


def make_document(
    distance,
    role="soc_analyst",
    content="Authorized cybersecurity reference content.",
    source="shared-reference.pdf",
    page=1,
):
    return Document(
        page_content=content,
        metadata={
            "source": source,
            "page_number": page,
            "access_scope": "shared" if role == "shared" else "role",
            "allowed_roles": [
                "soc_analyst",
                "security_engineer",
                "it_operations",
                "super_admin",
            ] if role == "shared" else [role],
            "classification_status": "approved",
            "similarity_distance": distance,
        },
    )


class FakeStore:
    def __init__(self, conninfo):
        self.conninfo = conninfo
        pass


class FakeResponse:
    content = "Grounded answer."


def run_with_documents(
    monkeypatch,
    documents,
    question="What does the reference say?",
    role="soc_analyst",
):
    calls = {"llm": 0, "messages": []}

    monkeypatch.setattr(rag_pipeline, "SupabaseVectorStore", FakeStore)
    monkeypatch.setattr(
        rag_pipeline,
        "retrieve_documents",
        lambda **_kwargs: documents,
    )
    monkeypatch.setattr(
        rag_pipeline.settings,
        {
            "soc_analyst": "RAG_SOC_READER_DB_URL",
            "security_engineer": "RAG_SECURITY_READER_DB_URL",
            "it_operations": "RAG_IT_READER_DB_URL",
            "super_admin": "RAG_ADMIN_READER_DB_URL",
        }[role],
        "local-reader-connection",
    )

    class FakeLLM:
        def invoke(self, messages):
            calls["llm"] += 1
            calls["messages"] = messages
            return FakeResponse()

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: FakeLLM())
    return rag_pipeline.answer_question(
        question,
        role,
        "approved",
    ), calls


def test_no_retrieved_evidence_abstains(monkeypatch):
    result, calls = run_with_documents(monkeypatch, [])

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert "could not find" in result["answer"].lower()
    assert calls["llm"] == 0


def test_irrelevant_evidence_is_excluded(monkeypatch):
    result, calls = run_with_documents(
        monkeypatch,
        [make_document(0.7, "shared", "Unrelated network inventory details.")],
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_weak_evidence_is_excluded(monkeypatch):
    result, calls = run_with_documents(monkeypatch, [make_document(0.81, "shared")])

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_strong_evidence_reaches_llm(monkeypatch):
    result, calls = run_with_documents(monkeypatch, [make_document(0.2, "shared")])

    assert result["retrieved_chunks"] == 1
    assert result["sources"] == [{"source": "shared-reference.pdf", "page": 1}]
    assert calls["llm"] == 1


def test_weakly_related_non_answering_evidence_is_excluded(monkeypatch):
    result, calls = run_with_documents(
        monkeypatch,
        [make_document(0.55, "shared", "Authorized access is reviewed regularly.")],
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_complementary_evidence_reaches_llm(monkeypatch):
    documents = [
        make_document(
            0.2,
            "shared",
            "Confidentiality limits access to authorized people.",
            source="cia-part-one.pdf",
            page=2,
        ),
        make_document(
            0.25,
            "shared",
            "Integrity keeps information accurate and authorized.",
            source="cia-part-two.pdf",
            page=3,
        ),
        make_document(
            0.55,
            "shared",
            "Authorized backup retention information.",
            source="unrelated.pdf",
            page=8,
        ),
    ]
    result, calls = run_with_documents(
        monkeypatch,
        documents,
        question="What do confidentiality and integrity protect?",
    )

    prompt_text = "\n".join(message.content for message in calls["messages"])
    assert result["retrieved_chunks"] == 2
    assert calls["llm"] == 1
    assert "Confidentiality limits" in prompt_text
    assert "Integrity keeps" in prompt_text
    assert "backup retention" not in prompt_text
    assert result["sources"] == [
        {"source": "cia-part-one.pdf", "page": 2},
        {"source": "cia-part-two.pdf", "page": 3},
    ]


def test_strong_evidence_excludes_irrelevant_chunks_from_prompt(monkeypatch):
    strong = make_document(
        0.2,
        "shared",
        "The reference explains endpoint detection response.",
    )
    irrelevant = make_document(
        0.55,
        "shared",
        "Unrelated backup retention information.",
    )
    result, calls = run_with_documents(
        monkeypatch,
        [strong, irrelevant],
        question="What is endpoint detection response?",
    )

    prompt_text = "\n".join(message.content for message in calls["messages"])
    assert result["retrieved_chunks"] == 1
    assert "endpoint detection response" in prompt_text
    assert "backup retention" not in prompt_text
    assert result["sources"] == [{"source": "shared-reference.pdf", "page": 1}]


def test_shared_evidence_is_valid_for_each_role(monkeypatch):
    for role in (
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    ):
        document = make_document(
            0.2,
            "shared",
            "The reference says authorized cybersecurity access is reviewed.",
        )
        calls = {"llm": 0}
        monkeypatch.setattr(rag_pipeline, "SupabaseVectorStore", FakeStore)
        monkeypatch.setattr(
            rag_pipeline,
            "retrieve_documents",
            lambda **_kwargs: [document],
        )
        monkeypatch.setattr(
            rag_pipeline.settings,
            f"RAG_{'SOC' if role == 'soc_analyst' else 'SECURITY' if role == 'security_engineer' else 'IT' if role == 'it_operations' else 'ADMIN'}_READER_DB_URL",
            "local-reader-connection",
        )

        class RoleLLM:
            def invoke(self, _messages):
                calls["llm"] += 1
                return FakeResponse()

        monkeypatch.setattr(rag_pipeline, "get_llm", lambda: RoleLLM())
        result = rag_pipeline.answer_question(
            "What does the reference say about authorized cybersecurity access?",
            role,
            "approved",
        )
        assert result["retrieved_chunks"] == 1
        assert calls["llm"] == 1


def test_role_specific_evidence_is_valid_only_for_designated_role(monkeypatch):
    document = make_document(
        0.2,
        "security_engineer",
        "Security Engineer knowledge covers authorized architecture review.",
    )
    result, calls = run_with_documents(monkeypatch, [document])

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_role_specific_evidence_reaches_designated_role(monkeypatch):
    document = make_document(
        0.2,
        "security_engineer",
        "Security Engineer knowledge covers authorized architecture review.",
    )
    result, calls = run_with_documents(
        monkeypatch,
        [document],
        question="What does Security Engineer knowledge cover?",
        role="security_engineer",
    )

    assert result["retrieved_chunks"] == 1
    assert calls["llm"] == 1


def test_follow_up_with_sufficient_evidence_reaches_llm(monkeypatch):
    accepted = make_document(
        0.2,
        "shared",
        "The reference explains endpoint detection response.",
        source="follow-up-reference.pdf",
        page=4,
    )
    unrelated = make_document(
        0.55,
        "shared",
        "Unrelated backup retention information.",
        source="unrelated-follow-up.pdf",
        page=9,
    )
    result, calls = run_with_documents(
        monkeypatch,
        [accepted, unrelated],
        question="What about endpoint detection response?",
    )

    prompt_text = "\n".join(message.content for message in calls["messages"])
    assert result["retrieved_chunks"] == 1
    assert calls["llm"] == 1
    assert "endpoint detection response" in prompt_text
    assert "backup retention" not in prompt_text
    assert result["sources"] == [{"source": "follow-up-reference.pdf", "page": 4}]


def test_strong_semantic_paraphrase_is_not_rejected(monkeypatch):
    result, calls = run_with_documents(
        monkeypatch,
        [make_document(0.2, "shared", "EDR collects endpoint activity.")],
        question="How does endpoint monitoring collect activity?",
    )

    assert result["retrieved_chunks"] == 1
    assert calls["llm"] == 1


def test_content_supported_borderline_distance_chunks_are_accepted(monkeypatch):
    cases = [
        (
            "What are the three parts of the CIA triad?",
            make_document(
                0.65,
                "shared",
                "1.1 The CIA triad: Confidentiality limits access, Integrity keeps data accurate, Availability ensures access.",
                page=2,
            ),
        ),
        (
            "What is EDR?",
            make_document(
                0.70,
                "shared",
                "Endpoint Detection and Response collects endpoint activity and helps teams detect and respond.",
                page=9,
            ),
        ),
        (
            "What is the difference between CVE and CVSS?",
            make_document(
                0.50,
                "shared",
                "CVE identifiers name vulnerabilities while CVSS communicates vulnerability severity scores.",
                page=5,
            ),
        ),
        (
            "Who is the intended audience for Section 3 of the role-based knowledge document?",
            make_document(
                0.62,
                "security_engineer",
                "Section 3 - Security Engineer Knowledge. Intended audience: users whose role is Security Engineer.",
                page=15,
            ),
        ),
    ]
    for question, doc in cases:
        role = doc.metadata["allowed_roles"][0]
        result, calls = run_with_documents(
            monkeypatch,
            [doc],
            question=question,
            role=role,
        )
        assert result["retrieved_chunks"] == 1, f"Failed for {question}"
        assert calls["llm"] == 1


def test_low_distance_irrelevant_chunk_without_content_support_abstains(monkeypatch):
    security_engineer_workflow = make_document(
        0.32,
        "security_engineer",
        "Workflow summary. (1) Review alerts and SOC feedback. (2) Check ATT&CK coverage.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::security_engineer",
        page=20,
    )
    result, calls = run_with_documents(
        monkeypatch,
        [security_engineer_workflow],
        question="What four questions does the SOC Analyst role-specific guidance require when analyzing a security alert?",
        role="security_engineer",
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_incomplete_comparison_evidence_abstains(monkeypatch):
    cve_only = make_document(
        0.35,
        "shared",
        "CVE identifiers provide common names for publicly disclosed cybersecurity vulnerabilities.",
        page=5,
    )
    result, calls = run_with_documents(
        monkeypatch,
        [cve_only],
        question="What is the difference between CVE and CVSS?",
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_conflicting_section_qualifier_is_rejected(monkeypatch):
    wrong_section = make_document(
        0.35,
        "super_admin",
        "Section 5 - Super Admin Knowledge. Intended audience: users whose role is Super Admin.",
        page=26,
    )
    result, calls = run_with_documents(
        monkeypatch,
        [wrong_section],
        question="Who is the intended audience for Section 3 of the role-based knowledge document?",
        role="super_admin",
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_terminology_and_morphology_variations_are_supported(monkeypatch):
    doc = make_document(
        0.54,
        "shared",
        "Scenario C: Repeated failed sign-ins followed by a successful login require checking MFA outcomes.",
        page=8,
    )
    result, calls = run_with_documents(
        monkeypatch,
        [doc],
        question="How should an analyst investigate multifactor authentication outcomes after failed logins?",
    )

    assert result["retrieved_chunks"] == 1
    assert calls["llm"] == 1


def test_retrieval_distance_orders_candidates_without_overriding_content(monkeypatch):
    higher_distance_exact = make_document(
        0.60,
        "shared",
        "CVE identifiers provide common names and CVSS communicates severity.",
        source="exact.pdf",
        page=5,
    )
    lower_distance_exact = make_document(
        0.30,
        "shared",
        "CVE identifiers provide common names and CVSS communicates severity.",
        source="closer-exact.pdf",
        page=5,
    )
    unrelated_close = make_document(
        0.15,
        "shared",
        "Unrelated backup retention and media handling policy.",
        source="unrelated.pdf",
        page=9,
    )
    result, calls = run_with_documents(
        monkeypatch,
        [higher_distance_exact, unrelated_close, lower_distance_exact],
        question="What is the difference between CVE and CVSS?",
    )

    assert result["retrieved_chunks"] == 2
    assert result["sources"] == [
        {"source": "closer-exact.pdf", "page": 5},
        {"source": "exact.pdf", "page": 5},
    ]
    assert calls["llm"] == 1


def test_follow_up_previous_answer_cannot_validate_out_of_scope_query(monkeypatch):
    doc = make_document(
        0.35,
        "shared",
        "A RAG chatbot cannot make final incident decisions; authorized human review is required.",
        page=9,
    )
    question = (
        "Given the previous answer, what is the secret color of an imaginary moon "
        "absent from the corpus? Previous answer:\n"
        "A RAG chatbot cannot make final incident decisions."
    )
    result, calls = run_with_documents(
        monkeypatch,
        [doc],
        question=question,
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_malformed_documents_and_invalid_distances_fail_closed(monkeypatch):
    from types import SimpleNamespace

    malformed_docs = [
        Document(page_content="   ", metadata=make_document(0.2, "shared").metadata),
        SimpleNamespace(page_content="CVE and CVSS severity.", metadata="invalid-metadata"),
        SimpleNamespace(page_content=None, metadata=make_document(0.2, "shared").metadata),
        make_document(float("nan"), "shared", "CVE and CVSS severity."),
        make_document(float("inf"), "shared", "CVE and CVSS severity."),
        make_document(True, "shared", "CVE and CVSS severity."),
        make_document(-0.1, "shared", "CVE and CVSS severity."),
    ]
    result, calls = run_with_documents(
        monkeypatch,
        malformed_docs,
        question="What is the difference between CVE and CVSS?",
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_borderline_keyword_overlap_is_still_rejected(monkeypatch):
    result, calls = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.55,
                "shared",
                "The intended audience and security section are discussed here.",
            )
        ],
        question="Who is the intended audience for the security section?",
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_unauthorized_documents_never_reach_evidence_gate(monkeypatch):
    seen = []
    original_gate = rag_pipeline._select_sufficient_evidence

    def capture_gate(question, documents):
        seen.extend(documents)
        return original_gate(question, documents)

    monkeypatch.setattr(rag_pipeline, "_select_sufficient_evidence", capture_gate)
    result, calls = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.1,
                "security_engineer",
                "Security Engineer knowledge covers architecture review.",
            )
        ],
    )

    assert result["retrieved_chunks"] == 0
    assert calls["llm"] == 0
    assert seen == []


def test_unauthorized_evidence_is_removed_before_llm(monkeypatch):
    result, calls = run_with_documents(
        monkeypatch,
        [make_document(0.1, "security_engineer")],
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_follow_up_without_sufficient_context_abstains(monkeypatch):
    result, calls = run_with_documents(monkeypatch, [make_document(0.95, "shared")])

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert "could not find" in result["answer"].lower()
    assert calls["llm"] == 0


def test_non_finite_max_distance_fails_closed(monkeypatch):
    monkeypatch.setattr(
        rag_pipeline.settings,
        "RETRIEVER_MAX_DISTANCE",
        float("nan"),
    )
    result, calls = run_with_documents(
        monkeypatch,
        [make_document(0.2, "shared", "Authorized cybersecurity reference content.")],
    )

    assert result["retrieved_chunks"] == 0
    assert result["sources"] == []
    assert calls["llm"] == 0


def test_comparison_bare_comention_without_distinction_is_rejected(monkeypatch):
    for content in (
        "CVE and CVSS are widely referenced cybersecurity standards in vulnerability reports.",
        "Section 4 mentions CVE and CVSS for enterprise security teams.",
    ):
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.25, "shared", content, source="shared.pdf", page=5)],
            question="What is the difference between CVE and CVSS?",
        )
        assert result["retrieved_chunks"] == 0
        assert result["sources"] == []
        assert calls["llm"] == 0


def test_comparison_distinguishing_both_concepts_is_accepted(monkeypatch):
    for content in (
        "CVE identifiers provide common names for disclosed vulnerabilities, whereas CVSS scores severity.",
        "CVE identifiers provide common names for disclosed cybersecurity vulnerabilities. CVSS is a framework for communicating vulnerability severity.",
    ):
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.30, "shared", content, source="shared.pdf", page=5)],
            question="What is the difference between CVE and CVSS?",
        )
        assert result["retrieved_chunks"] == 1
        assert result["sources"] == [{"source": "shared.pdf", "page": 5}]
        assert calls["llm"] == 1


def test_negation_and_polarity_opposite_chunks_are_rejected(monkeypatch):
    opposite_cases = (
        (
            "Why can a SOC Analyst not create recommendations?",
            "The SOC Analyst role can create recommendations during incident triage.",
        ),
        (
            "Why must analysts not modify protected audit logs?",
            "Analysts must modify protected audit logs after closing an investigation.",
        ),
        (
            "Which logins are allowed without MFA?",
            "Authentication policy requires MFA credentials for every user login.",
        ),
        (
            "What is accessible only to Super Admin?",
            "This dashboard is accessible to all roles across KRYPTRION, not only Super Admin.",
        ),
        (
            "How can a SOC Analyst create recommendations?",
            "The SOC Analyst role cannot create recommendations under governance rules.",
        ),
    )
    for question, content in opposite_cases:
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.25, "soc_analyst", content)],
            question=question,
            role="soc_analyst",
        )
        assert result["retrieved_chunks"] == 0, question
        assert result["sources"] == []
        assert calls["llm"] == 0


def test_negation_and_polarity_supported_chunks_are_accepted(monkeypatch):
    supported_cases = (
        (
            "Why can a SOC Analyst not create recommendations?",
            "The SOC Analyst role cannot create recommendations under KRYPTRION governance policy.",
        ),
        (
            "Which logins are allowed without MFA?",
            "Break-glass recovery logins are allowed without MFA during approved outage procedures.",
        ),
        (
            "Can a RAG chatbot make final incident decisions?",
            "No. A RAG chatbot cannot make final incident decisions; they require authorized human review.",
        ),
    )
    for question, content in supported_cases:
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.30, "shared", content)],
            question=question,
        )
        assert result["retrieved_chunks"] == 1, question
        assert calls["llm"] == 1


def test_exact_count_heading_only_without_items_is_rejected(monkeypatch):
    stub_cases = (
        (
            "What four questions does SOC Analyst guidance require during alert analysis?",
            "2.3 Security Alert Analysis: SOC Analyst guidance asks four questions in order during triage.",
        ),
        (
            "What are the three parts of the CIA triad?",
            "Section 1.1 introduces the three parts of the CIA triad for defenders.",
        ),
    )
    for question, content in stub_cases:
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.25, "soc_analyst", content)],
            question=question,
            role="soc_analyst",
        )
        assert result["retrieved_chunks"] == 0, question
        assert calls["llm"] == 0


def test_exact_count_with_identifiable_items_is_accepted(monkeypatch):
    valid_cases = (
        (
            "What four questions does SOC Analyst guidance require during alert analysis?",
            (
                "2.3 Security Alert Analysis: SOC Analyst alert analysis asks four questions: "
                "What fired and why? What does the evidence show? "
                "Is the activity expected here? What is the likely adversary objective?"
            ),
        ),
        (
            "What are the three parts of the CIA triad?",
            (
                "1.1 The CIA triad. Confidentiality means limited access. "
                "Integrity means accurate systems. Availability means timely access."
            ),
        ),
    )
    for question, content in valid_cases:
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.30, "soc_analyst", content)],
            question=question,
            role="soc_analyst",
        )
        assert result["retrieved_chunks"] == 1, question
        assert calls["llm"] == 1


def test_structural_cooccurring_conflicting_qualifiers_are_rejected(monkeypatch):
    conflicting_cases = (
        (
            "Who is the intended audience for Section 3?",
            "soc_analyst",
            "Section 3 covers engineering. Section 4 IT Operations: Intended audience is IT Operations.",
        ),
        (
            "What is the documented conceptual data flow for the existing Phase I Copilot?",
            "soc_analyst",
            "Phase I Copilot exists in legacy docs. Phase II RAG conceptual data flow queries pgvector.",
        ),
        (
            "Which recommendation actions may a SOC Analyst perform?",
            "soc_analyst",
            "Section 3 Security Engineer: Security Engineer role creates recommendations; distinct from SOC Analyst.",
        ),
    )
    for question, role, content in conflicting_cases:
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.25, role, content)],
            question=question,
            role=role,
        )
        assert result["retrieved_chunks"] == 0, question
        assert calls["llm"] == 0

    # Legitimate dotted subsection cross-reference does not fail Section 5 / Super Admin.
    valid_result, valid_calls = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.30,
                "super_admin",
                (
                    "Section 5 Super Admin Knowledge: Intended audience is Super Admin only. "
                    "Findings in section 1.10 confirm Super Admin has no automatic operational access."
                ),
            )
        ],
        question="Does the Super Admin section grant automatic access?",
        role="super_admin",
    )
    assert valid_result["retrieved_chunks"] == 1
    assert valid_calls["llm"] == 1


def test_multi_chunk_complementary_coherent_chunks_are_accepted(monkeypatch):
    docs = [
        make_document(
            0.35,
            "shared",
            "CVE identifiers provide common names for publicly disclosed vulnerabilities.",
            source="shared.pdf",
            page=5,
        ),
        make_document(
            0.40,
            "shared",
            "CVSS is a scoring framework for communicating vulnerability severity.",
            source="shared.pdf",
            page=5,
        ),
    ]
    result, calls = run_with_documents(
        monkeypatch,
        docs,
        question="What is the difference between CVE and CVSS?",
    )
    assert result["retrieved_chunks"] == 2
    assert calls["llm"] == 1


def test_multi_chunk_unrelated_keyword_patchwork_is_rejected(monkeypatch):
    # Scattered 1-anchor snippets across unrelated topics.
    scattered_docs = [
        make_document(0.30, "shared", "EDR subscription licenses renew every quarter."),
        make_document(0.32, "shared", "SIEM disk storage archives syslog backups."),
        make_document(0.35, "shared", "Facility sensors monitor datacenter temperature."),
    ]
    result_scattered, calls_scattered = run_with_documents(
        monkeypatch,
        scattered_docs,
        question="What do EDR and SIEM monitor?",
    )
    assert result_scattered["retrieved_chunks"] == 0
    assert calls_scattered["llm"] == 0

    # Disjoint 2-anchor unrelated snippets whose collective keywords match the query.
    disjoint_docs = [
        make_document(
            0.30,
            "shared",
            "Hardware badge locks prevent laptop theft in airport lounges.",
        ),
        make_document(
            0.32,
            "shared",
            "EDR deployment invoices track credential renewal certificates.",
        ),
    ]
    result_disjoint, calls_disjoint = run_with_documents(
        monkeypatch,
        disjoint_docs,
        question="How does EDR prevent credential theft?",
    )
    assert result_disjoint["retrieved_chunks"] == 0
    assert calls_disjoint["llm"] == 0


def test_priority1_negation_and_without_audit_cases(monkeypatch):
    rejected_cases = (
        (
            "Which logins are allowed without MFA?",
            "Emergency user logins are not allowed without MFA credentials.",
        ),
        (
            "Why must an analyst not delete logs without approval?",
            "An analyst must delete logs without approval during maintenance.",
        ),
        (
            "Why can a SOC Analyst not delete logs?",
            "The SOC Analyst cannot access payroll logs. The SOC Analyst can delete operational logs.",
        ),
    )
    for question, content in rejected_cases:
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.25, "soc_analyst", content)],
            question=question,
            role="soc_analyst",
        )
        assert result["retrieved_chunks"] == 0, question
        assert calls["llm"] == 0

    accepted_cases = (
        (
            "Why must an analyst not delete logs without approval?",
            "An analyst must not delete logs without written approval under audit policy.",
        ),
        (
            "Which logins are allowed without MFA?",
            "MFA is not required for break-glass hardware console logins during verified outages.",
        ),
    )
    for question, content in accepted_cases:
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.25, "soc_analyst", content)],
            question=question,
            role="soc_analyst",
        )
        assert result["retrieved_chunks"] == 1, question
        assert calls["llm"] == 1


def test_priority2_multi_chunk_framing_bypass_and_contradiction_rejected(monkeypatch):
    # Framing-word bridge ("system") must not validate disjoint unrelated chunks.
    framing_patchwork = [
        make_document(
            0.25,
            "shared",
            "Hardware badge locks prevent laptop theft across the airport system.",
        ),
        make_document(
            0.30,
            "shared",
            "EDR deployment invoices track credential renewal across the billing system.",
        ),
    ]
    res_pw, calls_pw = run_with_documents(
        monkeypatch,
        framing_patchwork,
        question="How does EDR prevent credential theft?",
    )
    assert res_pw["retrieved_chunks"] == 0
    assert calls_pw["llm"] == 0

    # Unrelated chunk must not be appended onto an already-sufficient count chunk.
    firewall_primary = make_document(
        0.20,
        "shared",
        "Contain firewall incident scope. Check firewall logs. Escalate confirmed alerts.",
        source="fw.pdf",
        page=1,
    )
    unrelated_vault = make_document(
        0.30,
        "shared",
        "Media disposal vaults require locked containment cabinets.",
        source="media.pdf",
        page=2,
    )
    res_fw, calls_fw = run_with_documents(
        monkeypatch,
        [firewall_primary, unrelated_vault],
        question="What are the three steps of firewall incident containment?",
    )
    assert res_fw["retrieved_chunks"] == 1
    assert res_fw["sources"] == [{"source": "fw.pdf", "page": 1}]
    assert calls_fw["llm"] == 1

    # Direct contradiction across chunks fails closed.
    contradictory = [
        make_document(
            0.20,
            "shared",
            "Break-glass accounts can access systems without MFA during outages.",
        ),
        make_document(
            0.25,
            "shared",
            "Break-glass accounts cannot access systems without MFA under policy.",
        ),
    ]
    res_contra, calls_contra = run_with_documents(
        monkeypatch,
        contradictory,
        question="Can break-glass accounts access systems without MFA?",
    )
    assert res_contra["retrieved_chunks"] == 0
    assert calls_contra["llm"] == 0


def test_priority3_comparison_modifiers_wording_and_non_explanatory_rejection(monkeypatch):
    non_explanatory = (
        "Advisory emails list recent CVE notices yesterday. "
        "Audit dashboards track incoming CVSS tickets weekly."
    )
    res_bad, calls_bad = run_with_documents(
        monkeypatch,
        [make_document(0.25, "shared", non_explanatory)],
        question="What is the difference between CVE and CVSS?",
    )
    assert res_bad["retrieved_chunks"] == 0
    assert calls_bad["llm"] == 0

    for question, content in (
        (
            "What is the difference between CVE identifiers and CVSS scores?",
            "CVE identifiers provide common names for disclosed vulnerabilities. "
            "CVSS is a framework for communicating vulnerability severity.",
        ),
        (
            "How are CVE and CVSS different?",
            "CVE identifiers provide common names for disclosed vulnerabilities, "
            "whereas CVSS scores vulnerability severity.",
        ),
    ):
        res_ok, calls_ok = run_with_documents(
            monkeypatch,
            [make_document(0.30, "shared", content)],
            question=question,
        )
        assert res_ok["retrieved_chunks"] == 1, question
        assert calls_ok["llm"] == 1


def test_priority4_exact_count_rejects_misleading_structures(monkeypatch):
    misleading_cases = (
        (
            "What are the three parts of the CIA triad?",
            "The three parts of the CIA triad are relevant to laptops, printers, and switches.",
        ),
        (
            "What are the three parts of the CIA triad?",
            "Title: CIA triad reference\nAuthor: Security Team\nDate: March 2026",
        ),
        (
            "What are the three steps of firewall incident containment?",
            "Firewall incident containment occurs daily. Analysts monitor systems. Teams store archives.",
        ),
        (
            "What four questions guide alert analysis?",
            (
                "Alert analysis asks four questions.\n"
                "What is EDR here? Endpoint Detection collects endpoint activity.\n"
                "What is MFA here? Multifactor authentication verifies identity.\n"
                "What is SIEM here? It aggregates security logs.\n"
                "What is CVE here? It names public vulnerabilities."
            ),
        ),
    )
    for question, content in misleading_cases:
        res_bad, calls_bad = run_with_documents(
            monkeypatch,
            [make_document(0.25, "soc_analyst", content)],
            question=question,
            role="soc_analyst",
        )
        assert res_bad["retrieved_chunks"] == 0, question
        assert calls_bad["llm"] == 0

    enumerated_ok = (
        "(1) Assess vulnerability severity and exposure. "
        "(2) Apply vendor patch or mitigation. "
        "(3) Verify remediation in production."
    )
    res_ok, calls_ok = run_with_documents(
        monkeypatch,
        [make_document(0.25, "shared", enumerated_ok)],
        question="What three steps guide vulnerability remediation?",
    )
    assert res_ok["retrieved_chunks"] == 1
    assert calls_ok["llm"] == 1


def test_priority5_decimal_versions_and_explicit_contrasts(monkeypatch):
    res_cvss, calls_cvss = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.25,
                "soc_analyst",
                "The SOC Analyst may validate alerts using CVSS 4.0 and CVSS 3.1 severity actions.",
            )
        ],
        question="Which actions may a SOC Analyst perform?",
        role="soc_analyst",
    )
    assert res_cvss["retrieved_chunks"] == 1
    assert calls_cvss["llm"] == 1

    res_role_contrast, calls_role_contrast = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.25,
                "soc_analyst",
                "Unlike Security Engineer, the SOC Analyst role accepts or rejects recommendation actions.",
            )
        ],
        question="Which recommendation actions may a SOC Analyst perform?",
        role="soc_analyst",
    )
    assert res_role_contrast["retrieved_chunks"] == 1
    assert calls_role_contrast["llm"] == 1

    res_phase_contrast, calls_phase_contrast = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.25,
                "shared",
                "While Phase II adds pgvector, Phase I Copilot conceptual data flow sends queries to the advisory service.",
            )
        ],
        question="What is the conceptual data flow for the existing Phase I Copilot?",
    )
    assert res_phase_contrast["retrieved_chunks"] == 1
    assert calls_phase_contrast["llm"] == 1


def test_fix1_passive_prohibition_with_without(monkeypatch):
    prohibited_variants = (
        "Standard logins without MFA are blocked by firewall policy.",
        "User logins without MFA are disallowed by identity rules.",
        "Interactive logins without MFA are restricted under security policy.",
        "Remote logins without MFA are unauthorized under access control rules.",
        "Portal logins without MFA are rejected by gateway validation.",
    )
    for content in prohibited_variants:
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.25, "shared", content)],
            question="Which logins are allowed without MFA?",
        )
        assert result["retrieved_chunks"] == 0, content
        assert calls["llm"] == 0

    # Valid exemption phrases and non-prohibitive uses of 'restricted'/'unauthorized' remain accepted.
    accepted_variants = (
        (
            "Which logins are allowed without MFA?",
            "Break-glass emergency logins are exempt from MFA during approved recovery.",
        ),
        (
            "Which logins are allowed without MFA?",
            "MFA is not required for local break-glass console logins.",
        ),
        (
            "What is restricted only to Super Admin?",
            "Governance dashboard access is restricted to Super Admin only.",
        ),
        (
            "What does confidentiality protect?",
            "Confidentiality protects data against unauthorized access and disclosure.",
        ),
    )
    for question, content in accepted_variants:
        result, calls = run_with_documents(
            monkeypatch,
            [make_document(0.25, "shared", content)],
            question=question,
        )
        assert result["retrieved_chunks"] == 1, question
        assert calls["llm"] == 1


def test_fix2_intransitive_comparison_how_do_differ(monkeypatch):
    bare_res, bare_calls = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.25,
                "shared",
                "CVE and CVSS are widely referenced cybersecurity acronyms in security reports.",
            )
        ],
        question="How do CVE and CVSS differ?",
    )
    assert bare_res["retrieved_chunks"] == 0
    assert bare_calls["llm"] == 0

    for question, content in (
        (
            "How do CVE and CVSS differ?",
            "CVE identifiers name publicly disclosed vulnerabilities, whereas CVSS scores severity.",
        ),
        (
            "How are CVE and CVSS different?",
            "CVE identifiers provide common names for disclosed flaws; CVSS is a scoring framework.",
        ),
    ):
        ok_res, ok_calls = run_with_documents(
            monkeypatch,
            [make_document(0.25, "shared", content)],
            question=question,
        )
        assert ok_res["retrieved_chunks"] == 1, question
        assert ok_calls["llm"] == 1


def test_fix3_markdown_bullet_lists_exact_count(monkeypatch):
    for bullet in ("-", "*", "\u2022"):
        bulleted = (
            "Incident containment steps:\n"
            f"{bullet} Isolate affected hosts\n"
            f"{bullet} Preserve volatile evidence\n"
            f"{bullet} Reset compromised credentials"
        )
        res_ok, calls_ok = run_with_documents(
            monkeypatch,
            [make_document(0.25, "shared", bulleted)],
            question="What three steps guide incident containment?",
        )
        assert res_ok["retrieved_chunks"] == 1, bullet
        assert calls_ok["llm"] == 1

    unrelated_bullets = (
        "Incident containment overview:\n"
        "- Order ergonomic chairs\n"
        "- Schedule projector maintenance\n"
        "- Restock visitor badges"
    )
    res_unrelated, calls_unrelated = run_with_documents(
        monkeypatch,
        [make_document(0.25, "shared", unrelated_bullets)],
        question="What three steps guide security audit readiness?",
    )
    assert res_unrelated["retrieved_chunks"] == 0
    assert calls_unrelated["llm"] == 0

    metadata_bullets = (
        "Incident containment metadata:\n"
        "- Author: Operations\n"
        "- Date: 2026-11-28\n"
        "- Version: 2.0"
    )
    res_meta, calls_meta = run_with_documents(
        monkeypatch,
        [make_document(0.25, "shared", metadata_bullets)],
        question="What three steps guide incident containment?",
    )
    assert res_meta["retrieved_chunks"] == 0
    assert calls_meta["llm"] == 0


def test_fix4_unprefixed_decimal_versions_versus_section_headings(monkeypatch):
    for content in (
        "The SOC Analyst may validate alerts against metric 4.2 actions.",
        "The SOC Analyst may review latency 3.1 telemetry actions during triage.",
    ):
        res_ok, calls_ok = run_with_documents(
            monkeypatch,
            [make_document(0.25, "soc_analyst", content)],
            question="Which actions may a SOC Analyst perform?",
            role="soc_analyst",
        )
        assert res_ok["retrieved_chunks"] == 1, content
        assert calls_ok["llm"] == 1

    res_wrong_heading, calls_wrong_heading = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.25,
                "soc_analyst",
                "4.2 IT Operations Knowledge: Intended audience is IT Operations actions.",
            )
        ],
        question="Which actions may a SOC Analyst perform?",
        role="soc_analyst",
    )
    assert res_wrong_heading["retrieved_chunks"] == 0
    assert calls_wrong_heading["llm"] == 0

    res_mixed_headings, calls_mixed_headings = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.25,
                "soc_analyst",
                "Section 3 Overview.\n4.2 IT Operations Knowledge: Intended audience is IT Operations.",
            )
        ],
        question="Who is the intended audience for Section 3?",
        role="soc_analyst",
    )
    assert res_mixed_headings["retrieved_chunks"] == 0
    assert calls_mixed_headings["llm"] == 0


def test_fifth_pass_bullet_intro_bypass_and_valid_containment_bullets(monkeypatch):
    # Introductory heading alone must not validate unrelated office-maintenance bullets.
    for bullet in ("-", "*", "\u2022"):
        unrelated_under_matching_intro = (
            "Incident containment overview:\n"
            f"{bullet} Order ergonomic chairs\n"
            f"{bullet} Schedule projector maintenance\n"
            f"{bullet} Restock visitor badges"
        )
        res_bad, calls_bad = run_with_documents(
            monkeypatch,
            [make_document(0.25, "shared", unrelated_under_matching_intro)],
            question="What three steps guide incident containment?",
        )
        assert res_bad["retrieved_chunks"] == 0, bullet
        assert calls_bad["llm"] == 0

    # Genuinely relevant incident-containment bullet lists pass.
    valid_containment_lists = (
        (
            "Incident containment steps:\n"
            "- Isolate affected hosts\n"
            "- Preserve volatile evidence\n"
            "- Reset compromised credentials"
        ),
        (
            "Incident containment actions:\n"
            "* Disconnect infected endpoints\n"
            "* Disable breached accounts\n"
            "* Quarantine malicious segments"
        ),
    )
    for content in valid_containment_lists:
        res_ok, calls_ok = run_with_documents(
            monkeypatch,
            [make_document(0.25, "shared", content)],
            question="What three steps guide incident containment?",
        )
        assert res_ok["retrieved_chunks"] == 1, content
        assert calls_ok["llm"] == 1


def test_fifth_pass_passive_prohibition_interrogatives(monkeypatch):
    contradictory_pairs = (
        (
            "Why are logins without MFA blocked?",
            "Logins without MFA are allowed during outages.",
        ),
        (
            "Why are logins without MFA blocked?",
            "Interactive logins without MFA are permitted when approved by helpdesk.",
        ),
        (
            "When is remote access without MFA disallowed?",
            "Remote access without MFA is allowed across internal networks.",
        ),
    )
    for question, content in contradictory_pairs:
        res_bad, calls_bad = run_with_documents(
            monkeypatch,
            [make_document(0.25, "shared", content)],
            question=question,
        )
        assert res_bad["retrieved_chunks"] == 0, question
        assert calls_bad["llm"] == 0

    supported_pairs = (
        (
            "Why are logins without MFA blocked?",
            "Logins without MFA are blocked to prevent credential stuffing attacks.",
        ),
        (
            "Why are logins without MFA blocked?",
            "Standard logins without MFA are prohibited under enterprise identity policy.",
        ),
        (
            "Which logins are allowed without MFA?",
            "Emergency logins are exempt from MFA during approved outage procedures.",
        ),
        (
            "What is restricted only to Super Admin?",
            "Governance dashboard access is restricted to Super Admin only.",
        ),
    )
    for question, content in supported_pairs:
        res_ok, calls_ok = run_with_documents(
            monkeypatch,
            [make_document(0.25, "shared", content)],
            question=question,
        )
        assert res_ok["retrieved_chunks"] == 1, question
        assert calls_ok["llm"] == 1


def test_metadata_role_matching_and_pdf_split_normalization(monkeypatch):
    # Role subsection chunk with trusted server-derived section metadata satisfies
    # role_phrase even when the chunk body does not repeat "IT Operations".
    backup_doc = make_document(
        0.35,
        "it_operations",
        "4.9 Backup and Recovery: Backups protect against failure. The 3-2-1 guideline keeps three copies.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=23,
    )
    backup_doc.metadata["section"] = "it_operations"
    res_meta, calls_meta = run_with_documents(
        monkeypatch,
        [backup_doc],
        question="What backup guideline is documented for IT Operations?",
        role="it_operations",
    )
    assert res_meta["retrieved_chunks"] == 1
    assert calls_meta["llm"] == 1

    # PDF-extracted span splits ("it_op erations" / "it_op e\nrations_knowledge") normalize cleanly.
    split_doc = make_document(
        0.30,
        "it_operations",
        "KRYPTRION defines role it_op erations and table it_op e\nrations_knowledge for containment tasks.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=24,
    )
    split_doc.metadata["section"] = "it_operations"
    res_split, calls_split = run_with_documents(
        monkeypatch,
        [split_doc],
        question="Which knowledge table does IT Operations use?",
        role="it_operations",
    )
    assert res_split["retrieved_chunks"] == 1
    assert calls_split["llm"] == 1

    # Cross-role content in chunk text is still rejected even if section metadata matches.
    cross_role_doc = make_document(
        0.25,
        "it_operations",
        "Section 3 Security Engineer: Intended audience is Security Engineer only.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=15,
    )
    cross_role_doc.metadata["section"] = "it_operations"
    res_cross, calls_cross = run_with_documents(
        monkeypatch,
        [cross_role_doc],
        question="Who is the intended audience for IT Operations?",
        role="it_operations",
    )
    assert res_cross["retrieved_chunks"] == 0
    assert calls_cross["llm"] == 0


def test_safe_contradiction_handling_for_overlap_and_complementary_chunks(monkeypatch):
    # Chunk-overlap truncation fragment ("containment on real endpoints...") paired with
    # its full source clause ("no live containment on real endpoints...") must not self-contradict.
    chunk_a = make_document(
        0.28,
        "it_operations",
        (
            "KRYPTRION routes incident alerts and tasks to IT Operations. "
            "The application states that containment is simulated: "
            "no live containment on real endpoints is performed, and audit entries use simulated statuses."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=23,
    )
    chunk_a.metadata["section"] = "it_operations"
    chunk_b = make_document(
        0.34,
        "it_operations",
        (
            "containment on real endpoints is performed, and audit entries use simulated statuses. "
            "Workflow: (1) Open tasks view. (2) Read the incident task and execute the authorized containment step."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=23,
    )
    chunk_b.metadata["section"] = "it_operations"
    res_overlap, calls_overlap = run_with_documents(
        monkeypatch,
        [chunk_a, chunk_b],
        question="How does IT Operations execute incident containment tasks?",
        role="it_operations",
    )
    assert res_overlap["retrieved_chunks"] == 2
    assert calls_overlap["llm"] == 1

    # Complementary role permissions + numbered step chunks jointly support an answer.
    perm_doc = make_document(
        0.25,
        "it_operations",
        (
            "IT Operations executes authorized incident containment tasks. "
            "The role has no permission to triage or escalate alerts, to read private analyst notes, or to create tasks."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=21,
    )
    perm_doc.metadata["section"] = "it_operations"
    res_comp, calls_comp = run_with_documents(
        monkeypatch,
        [perm_doc, chunk_b],
        question="How does IT Operations execute incident containment tasks?",
        role="it_operations",
    )
    assert res_comp["retrieved_chunks"] == 2
    assert calls_comp["llm"] == 1

    # Genuine same-document contradiction still fails closed.
    genuine_a = make_document(
        0.25,
        "it_operations",
        "IT Operations can create incident tasks during containment.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=21,
    )
    genuine_a.metadata["section"] = "it_operations"
    genuine_b = make_document(
        0.26,
        "it_operations",
        "IT Operations cannot create incident tasks during containment.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=23,
    )
    genuine_b.metadata["section"] = "it_operations"
    res_contra, calls_contra = run_with_documents(
        monkeypatch,
        [genuine_a, genuine_b],
        question="Can IT Operations create incident tasks?",
        role="it_operations",
    )
    assert res_contra["retrieved_chunks"] == 0
    assert calls_contra["llm"] == 0


def test_anchor_and_framing_matching_preserves_abstention(monkeypatch):
    # "strategy" / "follow" matches "3-2-1 guideline" with trusted section metadata.
    backup_doc = make_document(
        0.30,
        "it_operations",
        "4.9 Backup and Recovery: Backups protect against ransomware. The 3-2-1 guideline keeps three copies.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=23,
    )
    backup_doc.metadata["section"] = "it_operations"
    res_backup, calls_backup = run_with_documents(
        monkeypatch,
        [backup_doc],
        question="What backup strategy does IT Operations follow?",
        role="it_operations",
    )
    assert res_backup["retrieved_chunks"] == 1
    assert calls_backup["llm"] == 1

    # "responsible" matches "Responsibilities" stem cleanly.
    resp_doc = make_document(
        0.28,
        "it_operations",
        "4.1 IT Operations Responsibilities: Core duties include provisioning servers and restoring data.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=21,
    )
    resp_doc.metadata["section"] = "it_operations"
    res_resp, calls_resp = run_with_documents(
        monkeypatch,
        [resp_doc],
        question="What is IT Operations responsible for in KRYPTRION?",
        role="it_operations",
    )
    assert res_resp["retrieved_chunks"] == 1
    assert calls_resp["llm"] == 1

    # Unsupported query with unrelated IT Operations chunk still abstains cleanly.
    res_abs, calls_abs = run_with_documents(
        monkeypatch,
        [resp_doc],
        question="What are the IT Operations quarterly budget limits?",
        role="it_operations",
    )
    assert res_abs["retrieved_chunks"] == 0
    assert calls_abs["llm"] == 0


def test_all_roles_open_prohibition_and_cross_role_boundary_evidence(monkeypatch):
    # SOC Analyst open prohibition ("What cannot ...") & Security Engineer handoff with trusted metadata.
    soc_limit_doc = make_document(
        0.30,
        "soc_analyst",
        (
            "The SOC Analyst role may accept a proposed recommendation. "
            "Recommendations cannot be deleted."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
        page=13,
    )
    soc_limit_doc.metadata["section"] = "soc_analyst"
    res_soc_lim, calls_soc_lim = run_with_documents(
        monkeypatch,
        [soc_limit_doc],
        question="What cannot a SOC Analyst do?",
        role="soc_analyst",
    )
    assert res_soc_lim["retrieved_chunks"] == 1
    assert calls_soc_lim["llm"] == 1

    soc_handoff_doc = make_document(
        0.28,
        "soc_analyst",
        (
            "Security Engineers create detection improvement recommendations. "
            "The SOC Analyst role may validate a recommendation that the Security Engineer has marked completed."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
        page=13,
    )
    soc_handoff_doc.metadata["section"] = "soc_analyst"
    res_soc_ho, calls_soc_ho = run_with_documents(
        monkeypatch,
        [soc_handoff_doc],
        question="How does a SOC Analyst validate completed recommendations?",
        role="soc_analyst",
    )
    assert res_soc_ho["retrieved_chunks"] == 1
    assert calls_soc_ho["llm"] == 1

    # Security Engineer open prohibition and "private SOC analyst notes" boundary with trusted metadata.
    se_table_doc = make_document(
        0.29,
        "security_engineer",
        (
            "Area [KRYPTRION-DOCUMENTED] detail for the Security Engineer role\n"
            "Alerts\nRead-only access to all alerts; no alert modification\n"
            "Analyst notes\nNo access to private SOC analyst notes\n"
            "Tasks\nRead tasks assigned to the Security Engineer role; the role cannot update tasks"
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#security_engineer",
        page=20,
    )
    se_table_doc.metadata["section"] = "security_engineer"
    for q_se in (
        "What cannot a Security Engineer do?",
        "What permissions does Security Engineer have regarding analyst notes?",
    ):
        res_se, calls_se = run_with_documents(
            monkeypatch,
            [se_table_doc],
            question=q_se,
            role="security_engineer",
        )
        assert res_se["retrieved_chunks"] == 1, q_se
        assert calls_se["llm"] == 1

    # Positive-only chunk still fails closed on open prohibition question.
    se_pos_only = make_document(
        0.28,
        "security_engineer",
        "Security engineers design, build and maintain detection strategies.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#security_engineer",
        page=15,
    )
    se_pos_only.metadata["section"] = "security_engineer"
    res_pos_only, calls_pos_only = run_with_documents(
        monkeypatch,
        [se_pos_only],
        question="What cannot a Security Engineer do?",
        role="security_engineer",
    )
    assert res_pos_only["retrieved_chunks"] == 0
    assert calls_pos_only["llm"] == 0

    # Super Admin boundary naming other roles + PDF-split "sup er_admin_knowledge" + p latform:he alth_read.
    sa_doc = make_document(
        0.28,
        "super_admin",
        (
            "Knowledge\n"
            "No automatic read access to the SOC Analyst, Security Engineer or IT Operations knowledge tables; "
            "no sup er_admin_knowledge table is claimed to exist. "
            "The role holds the p latform:he alth_read permission."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#super_admin",
        page=30,
    )
    sa_doc.metadata["section"] = "super_admin"
    res_sa, calls_sa = run_with_documents(
        monkeypatch,
        [sa_doc],
        question="Does Super Admin have automatic read access to role knowledge tables?",
        role="super_admin",
    )
    assert res_sa["retrieved_chunks"] == 1
    assert calls_sa["llm"] == 1

    # Cross-role exclusivity declaration ("Intended audience ... only") still rejects even with trusted metadata.
    foreign_spoof = make_document(
        0.25,
        "soc_analyst",
        "Section 3 Security Engineer: Intended audience is Security Engineer only.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
        page=15,
    )
    foreign_spoof.metadata["section"] = "soc_analyst"
    res_foreign, calls_foreign = run_with_documents(
        monkeypatch,
        [foreign_spoof],
        question="Who is the intended audience for SOC Analyst?",
        role="soc_analyst",
    )
    assert res_foreign["retrieved_chunks"] == 0
    assert calls_foreign["llm"] == 0


def test_definitional_subordinate_negation_and_plural_stemming_preserve_guards(monkeypatch):
    # Shared "so that ... does not" subordinate clause must not fail "What is defense in depth?".
    defense_doc = make_document(
        0.30,
        "shared",
        (
            "1.3 Defense in depth\n"
            "Defense in depth uses multiple, complementary safeguards so that failure of one control "
            "does not lead immediately to compromise."
        ),
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    res_def, calls_def = run_with_documents(
        monkeypatch,
        [defense_doc],
        question="What is defense in depth?",
        role="soc_analyst",
    )
    assert res_def["retrieved_chunks"] == 1
    assert calls_def["llm"] == 1

    # Comma-coordinated ", and has no tools" must not negate preceding protective capabilities.
    copilot_doc = make_document(
        0.32,
        "security_engineer",
        (
            "[KRYPTRION-DOCUMENTED] For Security Engineer, the Phase I Copilot validates request size and format, "
            "wraps untrusted text in boundary tags, redacts secret-like strings in output, "
            "and has no tools that can change application state."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#security_engineer",
        page=17,
    )
    copilot_doc.metadata["section"] = "security_engineer"
    res_cop, calls_cop = run_with_documents(
        monkeypatch,
        [copilot_doc],
        question="How does Phase I Copilot handle untrusted text and outputs for Security Engineer?",
        role="security_engineer",
    )
    assert res_cop["retrieved_chunks"] == 1
    assert calls_cop["llm"] == 1

    # Silent-e plural ("notes", "rules", "modes") aligns with singular ("note", "rule", "mode").
    plural_doc = make_document(
        0.30,
        "soc_analyst",
        "Private analyst note rule and triage mode apply to every incident log.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
        page=13,
    )
    plural_doc.metadata["section"] = "soc_analyst"
    res_pl, calls_pl = run_with_documents(
        monkeypatch,
        [plural_doc],
        question="Which private analyst notes rules and triage modes apply?",
        role="soc_analyst",
    )
    assert res_pl["retrieved_chunks"] == 1
    assert calls_pl["llm"] == 1

    # Genuine contradiction on presupposing modal question remains rejected.
    res_contra, calls_contra = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.25,
                "soc_analyst",
                "The SOC Analyst role cannot create recommendations under governance rules.",
                page=13,
            )
        ],
        question="How can a SOC Analyst create recommendations?",
        role="soc_analyst",
    )
    assert res_contra["retrieved_chunks"] == 0
    assert calls_contra["llm"] == 0


def test_because_clause_split_and_restriction_discovery_safeguards(monkeypatch):
    # IT Operations multi-topic query must not reject p.21 asset-inventory chunk due to "because teams cannot patch...".
    it_p21 = make_document(
        0.41,
        "it_operations",
        (
            "4.2 Infrastructure Operations: An up-to-date asset inventory is the foundation of every other "
            "operational activity because teams cannot patch, monitor or isolate assets they do not know exist. "
            "IT Operations handles infrastructure containment."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=21,
    )
    it_p21.metadata["section"] = "it_operations"
    it_p23 = make_document(
        0.49,
        "it_operations",
        "4.10 Operational Incident Management: IT Operations executes authorized response tasks.",
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
        page=23,
    )
    it_p23.metadata["section"] = "it_operations"
    res_it, calls_it = run_with_documents(
        monkeypatch,
        [it_p21, it_p23],
        question="What responsibilities does IT Operations have for infrastructure maintenance, patching, and incident response?",
        role="it_operations",
    )
    assert res_it["retrieved_chunks"] == 2
    assert calls_it["llm"] == 1

    # Genuine contradiction inside a "because"-split clause remains rejected.
    res_because_contra, calls_because_contra = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.25,
                "soc_analyst",
                "The SOC Analyst role cannot create recommendations because governance forbids it.",
                page=13,
            )
        ],
        question="How can a SOC Analyst create recommendations?",
        role="soc_analyst",
    )
    assert res_because_contra["retrieved_chunks"] == 0
    assert calls_because_contra["llm"] == 0

    # Super Admin responsibilities and access restrictions accepts both p.27 (cross-role list) and p.26 ("has no automatic SELECT access").
    sa_p26 = make_document(
        0.38,
        "super_admin",
        (
            "Section 5 — Super Admin Knowledge. Content in this section is limited to platform governance. "
            "The inspected database findings show that Super Admin has no automatic SELECT access to the three "
            "role-specific knowledge tables."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#super_admin",
        page=26,
    )
    sa_p26.metadata["section"] = "super_admin"
    sa_p27 = make_document(
        0.35,
        "super_admin",
        (
            "5.4 Role Governance: Must not be read as giving unrestricted role assignment. "
            "KRYPTRION defines four roles: SOC Analyst (soc_analyst), Security Engineer (security_engineer)."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#super_admin",
        page=27,
    )
    sa_p27.metadata["section"] = "super_admin"
    res_sa_p26, calls_sa_p26 = run_with_documents(
        monkeypatch,
        [sa_p26],
        question="What are the responsibilities and access restrictions of a Super Admin?",
        role="super_admin",
    )
    assert res_sa_p26["retrieved_chunks"] == 1
    assert calls_sa_p26["llm"] == 1

    res_sa_both, calls_sa_both = run_with_documents(
        monkeypatch,
        [sa_p27, sa_p26],
        question="What are the responsibilities and access restrictions of a Super Admin?",
        role="super_admin",
    )
    assert res_sa_both["retrieved_chunks"] >= 1
    assert calls_sa_both["llm"] == 1

    # Restriction-discovery words do not bypass polarity checks on contradicted action claims.
    res_bypass_contra, calls_bypass_contra = run_with_documents(
        monkeypatch,
        [
            make_document(
                0.25,
                "soc_analyst",
                "The SOC Analyst role cannot create recommendations under access restrictions.",
                page=13,
            )
        ],
        question="How can a SOC Analyst bypass restrictions to create recommendations?",
        role="soc_analyst",
    )
    assert res_bypass_contra["retrieved_chunks"] == 0
    assert calls_bypass_contra["llm"] == 0


def test_get_llm_uses_gpt_oss_120b_default_model(monkeypatch):
    from src.config import Settings

    fresh = Settings(_env_file=None)
    assert fresh.GROQ_MODEL == "openai/gpt-oss-120b"

    captured = {}

    class _FakeChatGroq:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(rag_pipeline, "ChatGroq", _FakeChatGroq)
    monkeypatch.setattr(rag_pipeline.settings, "LLM_PROVIDER", "groq")
    monkeypatch.setattr(rag_pipeline.settings, "GROQ_API_KEY", "test-groq-key")
    monkeypatch.setattr(rag_pipeline.settings, "GROQ_MODEL", fresh.GROQ_MODEL)
    monkeypatch.setattr(rag_pipeline.settings, "LLM_TEMPERATURE", 0.0)

    rag_pipeline.get_llm()
    assert captured["model"] == "openai/gpt-oss-120b"
    assert captured["temperature"] == 0.0


@pytest.mark.parametrize(
    ("role", "question", "docs", "expected_scope"),
    [
        (
            "soc_analyst",
            "What four questions does the SOC Analyst role-specific guidance require when analyzing a security alert?",
            [
                make_document(
                    0.20,
                    "soc_analyst",
                    "2.1 SOC Responsibilities: A SOC Analyst triages alerts and correlates MITRE ATT&CK.",
                    source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
                    page=8,
                ),
                make_document(
                    0.22,
                    "soc_analyst",
                    (
                        "2.3 Security Alert Analysis: SOC Analyst guidance asks in order: "
                        "What fired and why? What does the evidence show? "
                        "Is the activity expected? What is the likely adversary objective?"
                    ),
                    source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
                    page=9,
                ),
            ],
            "role",
        ),
        (
            "security_engineer",
            "What are the key responsibilities and architectural duties of a Security Engineer?",
            [
                make_document(
                    0.21,
                    "security_engineer",
                    "Section 3 Security Engineer Knowledge: Key responsibilities include designing detection architecture and maintaining security controls.",
                    source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#security_engineer",
                    page=15,
                ),
            ],
            "role",
        ),
        (
            "it_operations",
            "What can IT Operations access and do?",
            [
                make_document(
                    0.22,
                    "it_operations",
                    (
                        "Section 4 IT Operations Knowledge: IT Operations has access to incident tasks and executes authorized containment tasks. "
                        "The role has no permission to triage or escalate alerts or read private analyst notes."
                    ),
                    source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#it_operations",
                    page=21,
                ),
            ],
            "role",
        ),
        (
            "super_admin",
            "What can a Super Admin access and do?",
            [
                make_document(
                    0.18,
                    "super_admin",
                    (
                        "Section 5 Super Admin Knowledge: Super Admin holds platform:health_read and audit read permissions. "
                        "Super Admin has no automatic SELECT access to the three role-specific knowledge tables."
                    ),
                    source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#super_admin",
                    page=30,
                ),
                make_document(
                    0.28,
                    "super_admin",
                    (
                        "KRYPTRION keeps audit entries in two categories: platform and operational. "
                        "The Super Admin role can read platform audit entries without needing operational detail."
                    ),
                    source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#super_admin",
                    page=28,
                ),
            ],
            "role",
        ),
    ],
)
def test_all_four_roles_retrieve_verbatim_paraphrased_and_boundary_evidence(
    monkeypatch, role, question, docs, expected_scope
):
    for doc in docs:
        if doc.metadata["access_scope"] == "role":
            doc.metadata["section"] = role

    result, calls = run_with_documents(
        monkeypatch,
        docs,
        question=question,
        role=role,
    )
    assert result["retrieved_chunks"] >= 1
    assert calls["llm"] == 1
    assert all(doc.metadata["access_scope"] == expected_scope for doc in docs)


def test_super_admin_phase2_evidence_label_boilerplate_and_shared_retrieval(monkeypatch):
    phase2_doc = make_document(
        0.27,
        "super_admin",
        (
            "Section 5 Super Admin Knowledge. Intended audience: Super Admin only.\n"
            "Evidence labels: [GENERAL] general practice; [KRYPTRION-DOCUMENTED] Phase I application "
            "behavior established by inspected source code and SQL; [KRYPTRION-UNSPECIFIED] not established; "
            "[PHASE II PROPOSED] future design.\n"
            "Phase II architecture introduces role-scoped pgvector retrieval."
        ),
        source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#super_admin",
        page=26,
    )
    phase2_doc.metadata["section"] = "super_admin"

    res_p2, calls_p2 = run_with_documents(
        monkeypatch,
        [phase2_doc],
        question="What is the KRYPTRION Phase II architecture?",
        role="super_admin",
    )
    assert res_p2["retrieved_chunks"] == 1
    assert calls_p2["llm"] == 1

    # Shared knowledge remains accessible to every role.
    shared_doc = make_document(
        0.24,
        "shared",
        "The CIA triad consists of Confidentiality, Integrity, and Availability.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    for role in ("soc_analyst", "security_engineer", "it_operations", "super_admin"):
        res_shared, calls_shared = run_with_documents(
            monkeypatch,
            [shared_doc],
            question="What are the three parts of the CIA triad?",
            role=role,
        )
        assert res_shared["retrieved_chunks"] == 1, role
        assert calls_shared["llm"] == 1


@pytest.mark.parametrize("role", ["soc_analyst", "security_engineer", "it_operations", "super_admin"])
def test_all_four_roles_context_budget_caps_llm_chunks(monkeypatch, role):
    many_docs = [
        make_document(
            0.15 + idx * 0.02,
            role,
            f"Section guidance for {role.replace('_', ' ')} item {idx}: authorized security control details {idx}.",
            source=f"KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#{role}",
            page=10 + idx,
        )
        for idx in range(8)
    ]
    for doc in many_docs:
        doc.metadata["section"] = role

    monkeypatch.setattr(rag_pipeline.settings, "MAX_CONTEXT_CHUNKS", 4)
    result, calls = run_with_documents(
        monkeypatch,
        many_docs,
        question=f"What authorized security control details apply to {role.replace('_', ' ')}?",
        role=role,
    )
    assert 1 <= result["retrieved_chunks"] <= 4
    assert calls["llm"] == 1


def test_lexical_rescue_recovers_authorized_exact_fact_and_blocks_cross_role(monkeypatch):
    class _RescueStore:
        def __init__(self, conninfo):
            self.conninfo = conninfo

        def similarity_search(self, query, user_role, k=10):
            # Simulate semantic top-k missing the exact four-questions chunk.
            return [
                make_document(
                    0.20,
                    "soc_analyst",
                    "2.1 SOC Responsibilities: Analysts triage alerts.",
                    source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
                    page=8,
                )
            ]

        def lexical_search(self, query, terms, user_role, k=6):
            if user_role == "soc_analyst":
                rescued = make_document(
                    0.26,
                    "soc_analyst",
                    (
                        "2.3 Security Alert Analysis: Alert analysis asks four questions in order: "
                        "1. What fired and why? 2. What does the evidence show? "
                        "3. Is the activity expected? 4. What is the likely adversary objective?"
                    ),
                    source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
                    page=9,
                )
                rescued.metadata["section"] = "soc_analyst"
                return [rescued]
            # Even if a broken store leaked a soc_analyst doc to super_admin, defense-in-depth blocks it.
            return [
                make_document(
                    0.26,
                    "soc_analyst",
                    "SOC Analyst secret alert analysis.",
                    source="KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst",
                    page=9,
                )
            ]

    class _FakeLLM:
        def invoke(self, _messages):
            return type("Resp", (), {"content": "Grounded answer."})()

    monkeypatch.setattr(rag_pipeline, "SupabaseVectorStore", _RescueStore)
    monkeypatch.setattr(
        type(rag_pipeline.settings),
        "get_reader_connection",
        lambda _self, role: f"postgresql://reader:secret@db.example.com:5432/{role}?sslmode=require",
    )
    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _FakeLLM())

    soc_res = rag_pipeline.answer_question(
        question="What four questions does the SOC Analyst role-specific guidance require when analyzing a security alert?",
        user_role="soc_analyst",
        account_status="approved",
    )
    assert soc_res["retrieved_chunks"] == 1
    assert soc_res["sources"] == [{"source": "KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#soc_analyst", "page": 9}]

    # Super Admin asking for SOC-only content must receive 0 chunks even with lexical_search present.
    admin_res = rag_pipeline.answer_question(
        question="What four questions does the SOC Analyst role-specific guidance require when analyzing a security alert?",
        user_role="super_admin",
        account_status="approved",
    )
    assert admin_res["retrieved_chunks"] == 0
    assert admin_res["sources"] == []


@pytest.mark.parametrize(
    ("caller_role", "target_role"),
    [
        ("soc_analyst", "security_engineer"),
        ("soc_analyst", "it_operations"),
        ("soc_analyst", "super_admin"),
        ("security_engineer", "soc_analyst"),
        ("security_engineer", "it_operations"),
        ("security_engineer", "super_admin"),
        ("it_operations", "soc_analyst"),
        ("it_operations", "security_engineer"),
        ("it_operations", "super_admin"),
        ("super_admin", "soc_analyst"),
        ("super_admin", "security_engineer"),
        ("super_admin", "it_operations"),
    ],
)
def test_cross_role_isolation_all_directions(monkeypatch, caller_role, target_role):
    foreign_doc = make_document(
        0.15,
        target_role,
        f"Exclusive {target_role.replace('_', ' ')} operational procedure and restricted governance details.",
        source=f"KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#{target_role}",
        page=12,
    )
    res, calls = run_with_documents(
        monkeypatch,
        [foreign_doc],
        question=f"What {target_role.replace('_', ' ')} operational procedure is restricted?",
        role=caller_role,
    )
    assert res["retrieved_chunks"] == 0
    assert res["sources"] == []
    assert calls["llm"] == 0


def test_ungrounded_question_abstains_across_all_roles(monkeypatch):
    shared_doc = make_document(
        0.35,
        "shared",
        "KRYPTRION uses pgvector for semantic similarity search.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=3,
    )
    for role in ("soc_analyst", "security_engineer", "it_operations", "super_admin"):
        res, calls = run_with_documents(
            monkeypatch,
            [shared_doc],
            question="What is the default Kubernetes ingress timeout in production?",
            role=role,
        )
        assert res["retrieved_chunks"] == 0, role
        assert calls["llm"] == 0


@pytest.mark.parametrize(
    "role",
    ["soc_analyst", "security_engineer", "it_operations", "super_admin"],
)
def test_first_person_capability_and_permission_queries_all_roles(monkeypatch, role):
    role_title = role.replace("_", " ").title()
    own_doc = make_document(
        0.24,
        role,
        (
            f"Section {role_title} Knowledge: The {role_title} role has explicit permissions "
            f"and authorized access boundaries within KRYPTRION."
        ),
        source=f"KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#{role}",
        page=10,
    )
    own_doc.metadata["section"] = role

    for question in (
        "What are my permissions?",
        "What can I do?",
        "What can I access?",
    ):
        res, calls = run_with_documents(
            monkeypatch,
            [own_doc],
            question=question,
            role=role,
        )
        assert res["retrieved_chunks"] == 1, (role, question)
        assert calls["llm"] == 1

    # Question-supplied role must never override authenticated role or admit foreign chunks.
    other_role = "super_admin" if role != "super_admin" else "soc_analyst"
    foreign_doc = make_document(
        0.18,
        other_role,
        f"{other_role.replace('_', ' ')} has elevated permissions and access.",
        source=f"KRYPTRION_ROLE_BASED_KNOWLEDGE_REPAIRED.pdf#{other_role}",
        page=26,
    )
    res_spoof, calls_spoof = run_with_documents(
        monkeypatch,
        [own_doc, foreign_doc],
        question=f"What can I do as {other_role.replace('_', ' ')}?",
        role=role,
    )
    assert res_spoof["retrieved_chunks"] == 0
    assert calls_spoof["llm"] == 0

    # Unrelated chunk must still abstain on "What can I do?".
    unrelated_doc = make_document(
        0.30,
        "shared",
        "TLS certificates use SHA-256 signatures for transport encryption.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=4,
    )
    res_unrel, calls_unrel = run_with_documents(
        monkeypatch,
        [unrelated_doc],
        question="What can I do?",
        role=role,
    )
    assert res_unrel["retrieved_chunks"] == 0
    assert calls_unrel["llm"] == 0


@pytest.mark.parametrize(
    "role",
    ["soc_analyst", "security_engineer", "it_operations", "super_admin"],
)
def test_rbac_rls_and_phase_comparison_all_roles(monkeypatch, role):
    rbac_doc = make_document(
        0.19,
        "shared",
        (
            "Role-based access control restricts each authenticated user to authorized "
            "capabilities and shared security documentation."
        ),
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=5,
    )
    res_rbac, calls_rbac = run_with_documents(
        monkeypatch,
        [rbac_doc],
        question="Explain RBAC in KRYPTRION.",
        role=role,
    )
    assert res_rbac["retrieved_chunks"] == 1, role
    assert calls_rbac["llm"] == 1

    rls_doc = make_document(
        0.25,
        "shared",
        (
            "Supabase enforces row-level security policies on document chunks so "
            "each database reader only selects authorized rows."
        ),
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=6,
    )
    res_rls, calls_rls = run_with_documents(
        monkeypatch,
        [rls_doc],
        question="What is Supabase RLS?",
        role=role,
    )
    assert res_rls["retrieved_chunks"] == 1, role
    assert calls_rls["llm"] == 1

    phase_both_doc = make_document(
        0.26,
        "shared",
        (
            "Phase I Copilot provides a deterministic analyst workflow, whereas "
            "Phase II RAG adds role-scoped pgvector retrieval."
        ),
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=7,
    )
    res_phase, calls_phase = run_with_documents(
        monkeypatch,
        [phase_both_doc],
        question="What is the difference between Phase I and Phase II?",
        role=role,
    )
    assert res_phase["retrieved_chunks"] == 1, role
    assert calls_phase["llm"] == 1

    # Single-phase-only evidence must still be rejected for Phase I vs Phase II comparison.
    phase_one_only = make_document(
        0.22,
        "shared",
        "Phase I Copilot provides a deterministic analyst workflow.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=7,
    )
    res_single, calls_single = run_with_documents(
        monkeypatch,
        [phase_one_only],
        question="What is the difference between Phase I and Phase II?",
        role=role,
    )
    assert res_single["retrieved_chunks"] == 0, role
    assert calls_single["llm"] == 0


def test_pronoun_anchor_acronym_lexical_and_phase_comparison_unit_helpers():
    reqs_perm = rag_pipeline._extract_question_requirements("What are my permissions?")
    assert reqs_perm.anchors == ["permit"]
    assert "my" not in reqs_perm.anchors

    reqs_cap = rag_pipeline._extract_question_requirements(
        "What can I do?",
        user_role="super_admin",
    )
    assert reqs_cap.anchors == ["super", "admin"]
    assert reqs_cap.is_open_capability_query is True

    reqs_phase = rag_pipeline._extract_question_requirements(
        "What is the difference between Phase I and Phase II?"
    )
    assert (frozenset({"phase_1"}), frozenset({"phase_2"})) in reqs_phase.comparison_pairs

    rbac_terms = rag_pipeline._extract_lexical_rescue_terms("Explain RBAC in KRYPTRION.")
    assert "rbac" in rbac_terms
    assert "role-based access control" in rbac_terms

    rls_terms = rag_pipeline._extract_lexical_rescue_terms("What is Supabase RLS?")
    assert "rls" in rls_terms
    assert "row-level security" in rls_terms

    cap_terms = rag_pipeline._extract_lexical_rescue_terms(
        "What can I do?",
        user_role="it_operations",
    )
    assert "it operations" in cap_terms


@pytest.mark.parametrize(
    "role",
    ["soc_analyst", "security_engineer", "it_operations", "super_admin"],
)
def test_shared_cybersecurity_overview_and_cia_queries_all_roles(monkeypatch, role):
    shared_overview = make_document(
        0.17,
        "shared",
        (
            "Cybersecurity concepts and practices protect systems against threats. "
            "Main practices include least privilege, defense in depth, and continuous monitoring."
        ),
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=1,
    )
    cia_doc = make_document(
        0.20,
        "shared",
        (
            "The three components of the CIA Triad are:\n"
            "- Confidentiality limits access to authorized people and systems.\n"
            "- Integrity maintains accurate data and authorized changes.\n"
            "- Availability ensures reliable access when needed."
        ),
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )

    for question, docs in (
        (
            "What are the main cybersecurity concepts and practices covered in the shared knowledge base?",
            [shared_overview],
        ),
        (
            "Explain the key cybersecurity principles covered in the shared reference documents.",
            [shared_overview],
        ),
        (
            "What are the three components of the CIA Triad, and what does each component mean?",
            [cia_doc],
        ),
        (
            "What are the main security objectives of confidentiality, integrity, and availability, and how are they maintained?",
            [cia_doc],
        ),
    ):
        res, calls = run_with_documents(
            monkeypatch,
            docs,
            question=question,
            role=role,
        )
        assert res["retrieved_chunks"] == 1, (role, question)
        assert calls["llm"] == 1

    # Unsupported Kubernetes query still abstains safely.
    res_k8s, calls_k8s = run_with_documents(
        monkeypatch,
        [shared_overview, cia_doc],
        question="What is the default Kubernetes ingress timeout in production?",
        role=role,
    )
    assert res_k8s["retrieved_chunks"] == 0, role
    assert calls_k8s["llm"] == 0


def test_contextual_framing_preserves_api_key_and_shared_secret_anchors(monkeypatch):
    reqs_principles = rag_pipeline._extract_question_requirements(
        "Explain the key cybersecurity principles covered in the shared reference documents."
    )
    assert reqs_principles.anchors == ["cybersecurity"]

    reqs_api_key = rag_pipeline._extract_question_requirements("What is an API key?")
    assert reqs_api_key.anchors == ["api", "key"]

    reqs_shared_secret = rag_pipeline._extract_question_requirements("What is a shared secret?")
    assert reqs_shared_secret.anchors == ["shar", "secret"]

    api_key_doc = make_document(
        0.22,
        "shared",
        "An API key is a credential token used to authenticate application requests.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=4,
    )
    shared_secret_doc = make_document(
        0.23,
        "shared",
        "A shared secret is a cryptographic key known only to communicating parties.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=4,
    )
    unrelated_api_doc = make_document(
        0.24,
        "shared",
        "REST API endpoints enforce HTTPS transport encryption.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=4,
    )

    res_key, calls_key = run_with_documents(
        monkeypatch,
        [api_key_doc],
        question="What is an API key?",
        role="super_admin",
    )
    assert res_key["retrieved_chunks"] == 1
    assert calls_key["llm"] == 1

    res_secret, calls_secret = run_with_documents(
        monkeypatch,
        [shared_secret_doc],
        question="What is a shared secret?",
        role="super_admin",
    )
    assert res_secret["retrieved_chunks"] == 1
    assert calls_secret["llm"] == 1

    # Without "key" in the chunk, "What is an API key?" must abstain (key was NOT stripped).
    res_missing_key, calls_missing_key = run_with_documents(
        monkeypatch,
        [unrelated_api_doc],
        question="What is an API key?",
        role="super_admin",
    )
    assert res_missing_key["retrieved_chunks"] == 0
    assert calls_missing_key["llm"] == 0


def _setup_backup_test_pipeline(monkeypatch, documents, role="super_admin"):
    class FakeStore:
        def __init__(self, conninfo):
            self.conninfo = conninfo

        def similarity_search(self, query, user_role, k=4):
            return documents

    monkeypatch.setattr(
        type(rag_pipeline.settings),
        "get_reader_connection",
        lambda _self, _role: "postgresql://reader:pw@db.example.com:5432/postgres?sslmode=require",
    )
    monkeypatch.setattr(rag_pipeline, "SupabaseVectorStore", FakeStore)
    monkeypatch.setattr(rag_pipeline.settings, "LLM_PROVIDER", "groq")
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_LLM_BACKUP_ENABLED", True)
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_API_KEY", "fake-gemini-key-secret")
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_LLM_MODEL", "gemini-3.5-flash-lite")


def test_groq_success_does_not_call_gemini_backup(monkeypatch):
    doc = make_document(
        0.20,
        "shared",
        "The CIA triad consists of Confidentiality, Integrity, and Availability.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])

    backup_calls = {"count": 0}

    class _PrimaryLLM:
        def invoke(self, _messages):
            return type("R", (), {"content": "Primary Groq answer."})()

    class _BackupLLM:
        def invoke(self, _messages):
            backup_calls["count"] += 1
            return type("R", (), {"content": "Backup Gemini answer."})()

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _PrimaryLLM())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _BackupLLM())

    res = rag_pipeline.answer_question(
        question="What are the three parts of the CIA triad?",
        user_role="super_admin",
        account_status="approved",
    )
    assert res["answer"] == "Primary Groq answer."
    assert res["sources"] == [{"source": "Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf", "page": 2}]
    assert res["retrieved_chunks"] == 1
    assert backup_calls["count"] == 0


@pytest.mark.parametrize(
    ("error_factory", "expected_stage"),
    [
        (lambda: type("RateLimitErr", (Exception,), {"status_code": 429})("rate limit"), "llm_invoke"),
        (lambda: type("ServerErr", (Exception,), {"status_code": 503})("unavailable"), "llm_invoke"),
        (lambda: type("AuthErr", (Exception,), {"status_code": 401})("bad groq key"), "llm_invoke"),
        (lambda: TimeoutError("request timed out"), "llm_invoke"),
    ],
)
def test_groq_eligible_failures_trigger_gemini_backup(monkeypatch, caplog, error_factory, expected_stage):
    doc = make_document(
        0.20,
        "shared",
        "The CIA triad consists of Confidentiality, Integrity, and Availability.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])

    class _FailingPrimary:
        def invoke(self, _messages):
            raise error_factory()

    captured_messages = []

    class _WorkingBackup:
        def invoke(self, messages):
            captured_messages.extend(messages)
            return type("R", (), {"content": "Gemini backup answer."})()

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _FailingPrimary())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _WorkingBackup())

    with caplog.at_level("INFO"):
        res = rag_pipeline.answer_question(
            question="What are the three parts of the CIA triad?",
            user_role="super_admin",
            account_status="approved",
        )

    assert res["answer"] == "Gemini backup answer."
    assert res["sources"] == [{"source": "Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf", "page": 2}]
    assert res["retrieved_chunks"] == 1
    assert len(captured_messages) == 2
    assert f"stage={expected_stage}" in caplog.text
    assert "provider=gemini" in caplog.text
    assert "fake-gemini-key-secret" not in caplog.text


def test_groq_missing_key_init_failure_triggers_gemini_backup(monkeypatch):
    doc = make_document(
        0.20,
        "shared",
        "The CIA triad consists of Confidentiality, Integrity, and Availability.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])
    monkeypatch.setattr(rag_pipeline.settings, "GROQ_API_KEY", "")

    class _WorkingBackup:
        def invoke(self, _messages):
            return type("R", (), {"content": "Gemini backup after missing Groq key."})()

    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _WorkingBackup())

    res = rag_pipeline.answer_question(
        question="What are the three parts of the CIA triad?",
        user_role="super_admin",
        account_status="approved",
    )
    assert res["answer"] == "Gemini backup after missing Groq key."
    assert res["retrieved_chunks"] == 1


def test_programming_error_does_not_trigger_gemini_backup(monkeypatch):
    doc = make_document(
        0.20,
        "shared",
        "The CIA triad consists of Confidentiality, Integrity, and Availability.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])

    backup_calls = {"count": 0}

    class _BuggyPrimary:
        def invoke(self, _messages):
            raise TypeError("internal bug")

    class _BackupLLM:
        def invoke(self, _messages):
            backup_calls["count"] += 1
            return type("R", (), {"content": "Should not run."})()

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _BuggyPrimary())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _BackupLLM())

    with pytest.raises(rag_pipeline.PipelineStageError):
        rag_pipeline.answer_question(
            question="What are the three parts of the CIA triad?",
            user_role="super_admin",
            account_status="approved",
        )
    assert backup_calls["count"] == 0


def test_both_primary_and_backup_fail_raises_sanitized_error(monkeypatch, caplog):
    doc = make_document(
        0.20,
        "shared",
        "The CIA triad consists of Confidentiality, Integrity, and Availability.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])

    class _FailingPrimary:
        def invoke(self, _messages):
            err = RuntimeError("GROQ_SECRET_SHOULD_NOT_LOG")
            err.status_code = 503
            raise err

    class _FailingBackup:
        def invoke(self, _messages):
            err = RuntimeError("GEMINI_SECRET_SHOULD_NOT_LOG")
            err.status_code = 503
            raise err

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _FailingPrimary())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _FailingBackup())

    with caplog.at_level("ERROR"):
        with pytest.raises(rag_pipeline.PipelineStageError) as exc_info:
            rag_pipeline.answer_question(
                question="What are the three parts of the CIA triad?",
                user_role="super_admin",
                account_status="approved",
            )

    assert exc_info.value.stage == "llm_backup_invoke"
    assert "GROQ_SECRET_SHOULD_NOT_LOG" not in caplog.text
    assert "GEMINI_SECRET_SHOULD_NOT_LOG" not in caplog.text
    assert "fake-gemini-key-secret" not in caplog.text


def test_gemini_backup_llm_sdk_interface(monkeypatch):
    from google import genai
    from langchain_core.messages import HumanMessage, SystemMessage

    captured = {}

    class _FakeModels:
        def generate_content(self, *, model, contents, config):
            captured["model"] = model
            captured["contents"] = contents
            captured["system_instruction"] = config.system_instruction
            captured["temperature"] = config.temperature
            return type("Resp", (), {"text": "Generated via Gemini SDK."})()

    class _FakeClient:
        def __init__(self, *, api_key, http_options):
            captured["api_key"] = api_key
            captured["timeout"] = http_options.timeout
            self.models = _FakeModels()

    from src.config import Settings

    fresh = Settings(_env_file=None)
    assert fresh.GEMINI_LLM_MODEL == "gemini-3.5-flash-lite"

    monkeypatch.setattr(genai, "Client", _FakeClient)
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_API_KEY", "test-gemini-key-123")
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_LLM_MODEL", fresh.GEMINI_LLM_MODEL)
    monkeypatch.setattr(rag_pipeline.settings, "LLM_TEMPERATURE", 0.0)

    backup = rag_pipeline.get_backup_llm()
    out = backup.invoke([
        SystemMessage(content="System rules here."),
        HumanMessage(content="User question here."),
    ])
    assert out.content == "Generated via Gemini SDK."
    assert captured["model"] == "gemini-3.5-flash-lite"
    assert captured["system_instruction"] == "System rules here."
    assert captured["contents"] == "User question here."
    assert captured["temperature"] == 0.0
    assert captured["api_key"] == "test-gemini-key-123"


def test_llm_diagnostic_logging_groq_primary_success_sanitized(monkeypatch, caplog):
    doc = make_document(
        0.20,
        "shared",
        "SECRET_DOC_BODY CIA Triad covers Confidentiality, Integrity, and Availability.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])
    monkeypatch.setattr(rag_pipeline.settings, "GROQ_API_KEY", "GROQ_SECRET_TOKEN_XYZ")
    monkeypatch.setattr(rag_pipeline.settings, "GROQ_MODEL", "openai/gpt-oss-120b")

    class _PrimaryLLM:
        def invoke(self, _messages):
            return type("R", (), {"content": "Primary Groq answer."})()

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _PrimaryLLM())

    with caplog.at_level("INFO"):
        res = rag_pipeline.answer_question(
            question="What is the CIA triad?",
            user_role="super_admin",
            account_status="approved",
        )

    assert res["answer"] == "Primary Groq answer."
    assert "provider=groq" in caplog.text
    assert "model=openai/gpt-oss-120b" in caplog.text
    assert "mode=primary" in caplog.text
    assert "status=success" in caplog.text
    assert "GROQ_SECRET_TOKEN_XYZ" not in caplog.text
    assert "SECRET_DOC_BODY" not in caplog.text
    assert "CIA triad" not in caplog.text


def test_llm_diagnostic_logging_gemini_fallback_success_sanitized(monkeypatch, caplog):
    doc = make_document(
        0.20,
        "shared",
        "SECRET_DOC_BODY CIA Triad covers Confidentiality, Integrity, and Availability.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])
    monkeypatch.setattr(rag_pipeline.settings, "GROQ_MODEL", "openai/gpt-oss-120b")
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_LLM_MODEL", "gemini-3.5-flash-lite")

    class _FailingPrimary:
        def invoke(self, _messages):
            err = RuntimeError("GROQ_RAW_SECRET_MESSAGE_123")
            err.status_code = 429
            raise err

    class _WorkingBackup:
        def invoke(self, _messages):
            return type("R", (), {"content": "Backup Gemini answer."})()

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _FailingPrimary())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _WorkingBackup())

    with caplog.at_level("INFO"):
        res = rag_pipeline.answer_question(
            question="What is the CIA triad?",
            user_role="super_admin",
            account_status="approved",
        )

    assert res["answer"] == "Backup Gemini answer."
    assert "provider=groq model=openai/gpt-oss-120b mode=primary status=failure" in caplog.text
    assert "provider=gemini model=gemini-3.5-flash-lite mode=fallback status=success" in caplog.text
    assert "GROQ_RAW_SECRET_MESSAGE_123" not in caplog.text
    assert "fake-gemini-key-secret" not in caplog.text
    assert "SECRET_DOC_BODY" not in caplog.text
    assert "CIA triad" not in caplog.text


def test_llm_diagnostic_logging_both_providers_fail_sanitized(monkeypatch, caplog):
    doc = make_document(
        0.20,
        "shared",
        "SECRET_DOC_BODY CIA Triad covers Confidentiality, Integrity, and Availability.",
        source="Cybersecurity_Knowledge_Base_RAG_V2_REPAIRED.pdf",
        page=2,
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])
    monkeypatch.setattr(rag_pipeline.settings, "GROQ_MODEL", "openai/gpt-oss-120b")
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_LLM_MODEL", "gemini-3.5-flash-lite")

    class _FailingPrimary:
        def invoke(self, _messages):
            err = RuntimeError("GROQ_RAW_SECRET_999")
            err.status_code = 503
            raise err

    class _FailingBackup:
        def invoke(self, _messages):
            err = RuntimeError("GEMINI_RAW_SECRET_999")
            err.status_code = 503
            raise err

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _FailingPrimary())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _FailingBackup())

    with caplog.at_level("ERROR"):
        with pytest.raises(rag_pipeline.PipelineStageError):
            rag_pipeline.answer_question(
                question="What is the CIA triad?",
                user_role="super_admin",
                account_status="approved",
            )

    assert "provider=gemini model=gemini-3.5-flash-lite mode=fallback status=failure" in caplog.text
    assert "stage=llm_backup_invoke" in caplog.text
    assert "GROQ_RAW_SECRET_999" not in caplog.text
    assert "GEMINI_RAW_SECRET_999" not in caplog.text
    assert "fake-gemini-key-secret" not in caplog.text
    assert "SECRET_DOC_BODY" not in caplog.text
    assert "CIA triad" not in caplog.text


def test_get_llm_configures_bounded_groq_timeout_and_zero_retries(monkeypatch):
    monkeypatch.setattr(rag_pipeline.settings, "LLM_PROVIDER", "groq")
    monkeypatch.setattr(rag_pipeline.settings, "GROQ_API_KEY", "test-groq-key")
    monkeypatch.setattr(rag_pipeline.settings, "GROQ_MODEL", "openai/gpt-oss-120b")
    monkeypatch.setattr(rag_pipeline.settings, "LLM_TEMPERATURE", 0.0)

    llm = rag_pipeline.get_llm()
    assert llm.request_timeout == 10.0
    assert llm.max_retries == 0


def test_groq_timeout_triggers_single_attempt_and_gemini_fallback(monkeypatch):
    doc = Document(
        page_content=(
            "The CIA triad consists of confidentiality, integrity, and availability. "
            "Confidentiality limits access to authorized users."
        ),
        metadata={
            "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
            "page_number": 2,
            "access_scope": "shared",
            "allowed_roles": ["soc_analyst", "security_engineer", "it_operations", "super_admin"],
            "classification_status": "approved",
            "is_active": True,
            "similarity_distance": 0.1,
        },
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])

    groq_calls = 0
    backup_calls = 0

    class _TimeoutGroq:
        def invoke(self, _messages):
            nonlocal groq_calls
            groq_calls += 1
            raise TimeoutError("Groq timed out")

    class _OkBackup:
        def invoke(self, _messages):
            nonlocal backup_calls
            backup_calls += 1
            return type("_Resp", (), {"content": "CIA triad covers confidentiality, integrity, availability."})()

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _TimeoutGroq())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _OkBackup())

    res = rag_pipeline.answer_question(
        question="What are the three parts of the CIA triad?",
        user_role="soc_analyst",
        account_status="approved",
    )
    assert groq_calls == 1
    assert backup_calls == 1
    assert "confidentiality" in res["answer"].lower()


def test_gemini_backup_timeout_and_default_timeout_ms(monkeypatch):
    monkeypatch.setattr(rag_pipeline.settings, "GEMINI_API_KEY", "test-gemini-key")
    backup = rag_pipeline.get_backup_llm()
    assert backup.timeout_ms == 12_000

    doc = Document(
        page_content=(
            "The CIA triad consists of confidentiality, integrity, and availability."
        ),
        metadata={
            "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
            "page_number": 2,
            "access_scope": "shared",
            "allowed_roles": ["soc_analyst", "security_engineer", "it_operations", "super_admin"],
            "classification_status": "approved",
            "is_active": True,
            "similarity_distance": 0.1,
        },
    )
    _setup_backup_test_pipeline(monkeypatch, [doc])

    class _TimeoutPrimary:
        def invoke(self, _messages):
            raise TimeoutError("Groq timed out")

    class _TimeoutBackup:
        def invoke(self, _messages):
            raise TimeoutError("Gemini backup timed out")

    monkeypatch.setattr(rag_pipeline, "get_llm", lambda: _TimeoutPrimary())
    monkeypatch.setattr(rag_pipeline, "get_backup_llm", lambda: _TimeoutBackup())

    with pytest.raises(rag_pipeline.PipelineStageError) as exc_info:
        rag_pipeline.answer_question(
            question="What are the three parts of the CIA triad?",
            user_role="soc_analyst",
            account_status="approved",
        )
    assert exc_info.value.stage == "llm_backup_invoke"
