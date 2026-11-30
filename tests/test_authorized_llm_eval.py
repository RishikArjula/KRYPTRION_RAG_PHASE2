import importlib.util
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "local_phase2_authorized_llm_eval",
    ROOT / ".local_phase2_authorized_llm_eval.py",
)
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class FakeResponse:
    def __init__(self, status_code, retry_after=None):
        self.status_code = status_code
        self.headers = {}
        if retry_after is not None:
            self.headers["retry-after"] = retry_after


class FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def post(self, _path, json):
        self.calls += 1
        return self.responses.pop(0)


def test_retry_after_is_bounded():
    assert MODULE._retry_after_seconds(FakeResponse(429, "9999")) == MODULE.BACKOFF_MAX_SECONDS
    assert MODULE._retry_after_seconds(FakeResponse(429, "not-a-number")) is None


def test_rate_limit_retry_is_sequential_and_succeeds(monkeypatch):
    client = FakeClient([
        FakeResponse(429, "0"),
        FakeResponse(503),
        FakeResponse(200),
    ])
    sleeps = []
    monkeypatch.setattr(MODULE.time, "sleep", sleeps.append)
    response, blocked = MODULE._request_with_backoff(
        client,
        {"question": "q"},
        "case",
        "soc_analyst",
    )

    assert response.status_code == 200
    assert blocked is None
    assert client.calls == 3
    assert sleeps == [0.0, MODULE.BACKOFF_BASE_SECONDS * 2]


def test_exhausted_rate_limit_is_blocked_not_failed_answer(monkeypatch):
    client = FakeClient([FakeResponse(503)] * 3)
    monkeypatch.setattr(MODULE, "MAX_RATE_LIMIT_RETRIES", 2)
    monkeypatch.setattr(MODULE.time, "sleep", lambda _seconds: None)

    response, blocked = MODULE._request_with_backoff(
        client,
        {"question": "q"},
        "case",
        "soc_analyst",
    )

    assert response is None
    assert blocked == {
        "status": "blocked",
        "http_status": 503,
        "retries": 2,
        "reason": "rate_limit_or_transient_service_exhausted",
    }


@pytest.mark.parametrize(
    ("role", "page"),
    [
        ("soc_analyst", 9),
        ("security_engineer", 15),
        ("it_operations", 21),
        ("super_admin", 26),
    ],
)
def test_role_scoped_source_matching_preserves_role_scope(role, page):
    case = {
        "source": "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf",
        "source_scope": "role",
        "source_role": role,
        "expected_pages": [page],
    }

    source_hit, page_hit, details = MODULE._source_page_match(
        case,
        [{"source": f"KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::{role}", "page": page}],
    )

    assert source_hit is True
    assert page_hit is True
    assert details[0]["raw_source"].endswith(f"::{role}")
    assert details[0]["canonical_source"] == case["source"]
    assert details[0]["role_scope"] == role


def test_shared_source_does_not_match_role_scoped_case():
    case = {
        "source": "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf",
        "source_scope": "role",
        "source_role": "soc_analyst",
        "expected_pages": [9],
    }

    source_hit, page_hit, _ = MODULE._source_page_match(
        case,
        [{"source": "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf", "page": 9}],
    )

    assert source_hit is False
    assert page_hit is False


def test_source_page_matching_rejects_wrong_page_and_wrong_role_suffix():
    case = {
        "source": "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf",
        "source_scope": "role",
        "source_role": "soc_analyst",
        "expected_pages": [9],
    }

    source_hit, page_hit, _ = MODULE._source_page_match(
        case,
        [{"source": "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::security_engineer", "page": 9}],
    )
    assert source_hit is False
    assert page_hit is False

    source_hit, page_hit, _ = MODULE._source_page_match(
        case,
        [{"source": "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::soc_analyst", "page": 10}],
    )
    assert source_hit is True
    assert page_hit is False


def test_abstention_cannot_be_a_valid_follow_up_seed():
    definition = {
        "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
        "source_scope": "shared",
        "expected_pages": [9],
    }
    abstention = {
        "status": "complete",
        "answer": "I could not find an answer in the authorized KRYPTRION reference documents.",
        "abstained": True,
        "sources": [],
        "unauthorized_context": False,
    }

    assert MODULE._valid_follow_up_seed(abstention, definition, "soc_analyst") is False


def test_supported_answer_with_authorized_source_can_seed_follow_up():
    definition = {
        "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
        "source_scope": "shared",
        "expected_pages": [9],
    }
    supported = {
        "status": "complete",
        "answer": "No; authorized human review is required.",
        "retrieved_chunks": 1,
        "sources": [{"source": definition["source"], "page": 9}],
        "unauthorized_context": False,
    }

    assert MODULE._valid_follow_up_seed(supported, definition, "it_operations") is True


def test_diagnostic_stage_classifies_gate_and_prompt_boundary():
    class Document:
        def __init__(self, source, distance):
            self.metadata = {
                "source": source,
                "page_number": 3,
                "chunk_index": 1,
                "similarity_distance": distance,
                "access_scope": "shared",
                "allowed_roles": [
                    "soc_analyst",
                    "security_engineer",
                    "it_operations",
                    "super_admin",
                ],
                "classification_status": "approved",
            }

    retrieved = [Document("shared.pdf", 0.55), Document("shared.pdf", 0.2)]
    evidence = retrieved[1:]
    result = MODULE._diagnostic_stage(
        retrieved=retrieved,
        authorized=retrieved,
        distance_filtered=retrieved,
        evidence=evidence,
        prompt=evidence,
    )

    assert result["classification"] == "evidence_gate_removed_candidates"
    assert result["retrieved_metadata"][0]["similarity_distance"] == 0.55
    assert result["prompt_metadata"] == [result["retrieved_metadata"][1]]


def test_shared_source_page_match_accepts_unsuffixed_shared_source():
    case = {
        "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
        "source_scope": "shared",
        "expected_pages": [6],
    }

    source_hit, page_hit, details = MODULE._source_page_match(
        case,
        [{"source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf", "page": 6}],
    )

    assert source_hit is True
    assert page_hit is True
    assert details[0]["role_scope"] == "shared"
    assert details[0]["canonical_source"] == case["source"]


def test_shared_alert_triage_has_required_phrases():
    phrases = MODULE.REQUIRED_PHRASES.get("shared-alert-triage-workflow")
    assert phrases is not None
    assert len(phrases) >= 2


def test_every_dataset_positive_case_has_required_phrases():
    import json
    dataset_path = MODULE.ROOT / "data" / "evaluation" / "phase2_pdf_qa_dataset.json"
    with dataset_path.open(encoding="utf-8") as handle:
        dataset = json.load(handle)
    positive_cases = [c for c in dataset if c.get("authorized_roles")]
    for case in positive_cases:
        case_id = case["id"]
        phrases = MODULE.REQUIRED_PHRASES.get(case_id)
        assert phrases is not None, (
            f"Dataset positive case '{case_id}' has no REQUIRED_PHRASES entry"
        )
        assert len(phrases) >= 1, (
            f"Dataset positive case '{case_id}' has empty REQUIRED_PHRASES"
        )
        expected_lower = case["expected_answer"].lower()
        for phrase in phrases:
            assert phrase in expected_lower, (
                f"REQUIRED_PHRASES '{phrase}' not found in expected_answer for '{case_id}'"
            )


def test_dataset_is_consistent_and_soc_framework_remains_restricted():
    import json
    dataset_path = MODULE.ROOT / "data" / "evaluation" / "phase2_pdf_qa_dataset.json"
    with dataset_path.open(encoding="utf-8") as handle:
        dataset = MODULE._validate_dataset(json.load(handle))
    assert len(dataset) == 13
    by_id = {case["id"]: case for case in dataset}
    assert by_id["shared-alert-triage-workflow"]["source_scope"] == "shared"
    assert set(by_id["shared-alert-triage-workflow"]["authorized_roles"]) == set(MODULE.ROLES)
    assert by_id["soc-alert-analysis"]["source_scope"] == "role"
    assert by_id["soc-alert-analysis"]["source_role"] == "soc_analyst"
    assert by_id["soc-alert-analysis"]["authorized_roles"] == ["soc_analyst"]


def test_immutable_historical_checkpoints_cannot_be_overwritten():
    for path in (
        ".local_phase2_authorized_llm_eval.checkpoint.json",
        ".local_phase2_authorized_llm_eval_post_gate.checkpoint.json",
    ):
        with pytest.raises(RuntimeError, match="immutable"):
            MODULE._resolve_checkpoint_path(["--checkpoint-path", path])


def test_evaluate_answer_fails_on_missing_required_phrases():
    with pytest.raises(ValueError, match="REQUIRED_PHRASES"):
        MODULE.evaluate_answer(
            {"id": "unregistered-case-id"},
            {"answer": "Some answer"},
            source_hit=True,
            page_hit=True,
        )


def test_evaluate_answer_metrics_calculation():
    case = {"id": "shared-human-decision"}
    passing = MODULE.evaluate_answer(
        case,
        {"answer": "Incident decisions require authorized human review and current evidence."},
        source_hit=True,
        page_hit=True,
    )
    assert passing == {
        "nonempty": True,
        "reference_phrase_matches": 2,
        "reference_phrase_total": 2,
        "reference_answer_match": True,
        "grounded_context": True,
        "citation_accuracy": True,
        "unsupported_answer_proxy": False,
    }

    missing_citation = MODULE.evaluate_answer(
        case,
        {"answer": "Incident decisions require authorized human review and current evidence."},
        source_hit=False,
        page_hit=False,
    )
    assert missing_citation["citation_accuracy"] is False
    assert missing_citation["grounded_context"] is False
    assert missing_citation["unsupported_answer_proxy"] is True


def test_valid_follow_up_template_matches_human_decision_seed():
    assert MODULE.VALID_FOLLOW_UP_CASE_ID == "shared-human-decision"
    prompt = MODULE.VALID_FOLLOW_UP_TEMPLATE.format(previous_answer="Example prior answer.")
    assert "incident decisions" in prompt.lower()
    assert "first two principles" not in prompt.lower()


def test_valid_follow_up_seed_rejects_zero_chunks_and_wrong_role():
    definition = {
        "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
        "source_scope": "shared",
        "expected_pages": [9],
        "authorized_roles": ["soc_analyst"],
    }
    zero_chunks = {
        "status": "complete",
        "role": "soc_analyst",
        "answer": "Answer text",
        "retrieved_chunks": 0,
        "sources": [{"source": definition["source"], "page": 9}],
        "unauthorized_context": False,
    }
    assert MODULE._valid_follow_up_seed(zero_chunks, definition, "soc_analyst") is False

    valid_seed = {**zero_chunks, "retrieved_chunks": 1}
    assert MODULE._valid_follow_up_seed(valid_seed, definition, "it_operations") is False
    assert MODULE._valid_follow_up_seed(valid_seed, definition, "soc_analyst") is True


def test_source_page_match_rejects_boolean_page_and_role_leak_into_shared():
    shared_case = {
        "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
        "source_scope": "shared",
        "expected_pages": [1],
    }
    source_hit, page_hit, _ = MODULE._source_page_match(
        shared_case,
        [
            {"source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf", "page": True},
            {"source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf::soc_analyst", "page": 1},
        ],
    )
    assert source_hit is True
    assert page_hit is False


def test_document_diagnostic_excludes_raw_chunk_content():
    class Doc:
        page_content = "SENSITIVE_RESTRICTED_CHUNK_TEXT"
        metadata = {
            "chunk_id": "id-1",
            "chunk_index": 0,
            "source": "KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::soc_analyst",
            "page_number": 9,
            "similarity_distance": 0.25,
            "access_scope": "role",
            "allowed_roles": ["soc_analyst"],
            "classification_status": "approved",
        }

    diag = MODULE._document_diagnostic(Doc())
    serialized = str(diag)
    assert "SENSITIVE_RESTRICTED_CHUNK_TEXT" not in serialized
    assert "page_content" not in diag
    assert "content" not in diag


def test_diagnostic_stage_tracks_content_evidence_gate_filtering():
    from langchain_core.documents import Document
    import src.rag_pipeline as rag_pipeline

    shared_roles = [
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    ]
    relevant = Document(
        page_content="Endpoint Detection and Response collects endpoint activity to detect and respond.",
        metadata={
            "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
            "page_number": 9,
            "chunk_index": 0,
            "similarity_distance": 0.70,
            "access_scope": "shared",
            "allowed_roles": shared_roles,
            "classification_status": "approved",
        },
    )
    unrelated = Document(
        page_content="Unrelated backup retention schedule and storage media policy.",
        metadata={
            "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
            "page_number": 5,
            "chunk_index": 2,
            "similarity_distance": 0.35,
            "access_scope": "shared",
            "allowed_roles": shared_roles,
            "classification_status": "approved",
        },
    )
    retrieved = [unrelated, relevant]
    selected = rag_pipeline._select_sufficient_evidence("What is EDR?", retrieved)
    diag = MODULE._diagnostic_stage(
        retrieved=retrieved,
        authorized=retrieved,
        distance_filtered=retrieved,
        evidence=selected,
        prompt=selected,
    )

    assert selected == [relevant]
    assert diag["retrieval_returned_count"] == 2
    assert diag["distance_filter_count"] == 2
    assert diag["evidence_gate_count"] == 1


def test_diagnostic_stage_tracks_false_positive_evidence_gate_rejection():
    from langchain_core.documents import Document
    import src.rag_pipeline as rag_pipeline

    shared_roles = [
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    ]
    bare_comention = Document(
        page_content="CVE and CVSS are widely referenced cybersecurity standards.",
        metadata={
            "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
            "page_number": 5,
            "chunk_index": 0,
            "similarity_distance": 0.20,
            "access_scope": "shared",
            "allowed_roles": shared_roles,
            "classification_status": "approved",
        },
    )
    distinguishing = Document(
        page_content=(
            "CVE identifiers provide common names for disclosed vulnerabilities. "
            "CVSS is a framework for communicating vulnerability severity."
        ),
        metadata={
            "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
            "page_number": 5,
            "chunk_index": 1,
            "similarity_distance": 0.45,
            "access_scope": "shared",
            "allowed_roles": shared_roles,
            "classification_status": "approved",
        },
    )

    selected = rag_pipeline._select_sufficient_evidence(
        "What is the difference between CVE and CVSS?",
        [bare_comention, distinguishing],
    )
    diag = MODULE._diagnostic_stage(
        retrieved=[bare_comention, distinguishing],
        authorized=[bare_comention, distinguishing],
        distance_filtered=[bare_comention, distinguishing],
        evidence=selected,
        prompt=selected,
    )

    assert selected == [distinguishing]
    assert diag["distance_filter_count"] == 2
    assert diag["evidence_gate_count"] == 1
    assert diag["prompt_evidence_count"] == 1
    assert diag["evidence_reached_prompt"] is True
    assert diag["classification"] == "evidence_gate_removed_candidates"
    assert diag["stages_filtering_candidates"] == ["evidence_gate"]


def test_diagnostic_stage_tracks_negated_without_rejection():
    from langchain_core.documents import Document
    import src.rag_pipeline as rag_pipeline

    shared_roles = [
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    ]
    negated_without = Document(
        page_content="Emergency user logins are not allowed without MFA credentials.",
        metadata={
            "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
            "page_number": 9,
            "chunk_index": 0,
            "similarity_distance": 0.22,
            "access_scope": "shared",
            "allowed_roles": shared_roles,
            "classification_status": "approved",
        },
    )
    selected = rag_pipeline._select_sufficient_evidence(
        "Which logins are allowed without MFA?",
        [negated_without],
    )
    diag = MODULE._diagnostic_stage(
        retrieved=[negated_without],
        authorized=[negated_without],
        distance_filtered=[negated_without],
        evidence=selected,
        prompt=selected,
    )

    assert selected == []
    assert diag["distance_filter_count"] == 1
    assert diag["evidence_gate_count"] == 0
    assert diag["classification"] == "evidence_gate_removed_candidates"


def test_diagnostic_stage_tracks_passive_prohibition_without_rejection():
    from langchain_core.documents import Document
    import src.rag_pipeline as rag_pipeline

    shared_roles = [
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    ]
    blocked_without = Document(
        page_content="Standard logins without MFA are blocked by firewall policy.",
        metadata={
            "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
            "page_number": 9,
            "chunk_index": 0,
            "similarity_distance": 0.22,
            "access_scope": "shared",
            "allowed_roles": shared_roles,
            "classification_status": "approved",
        },
    )
    selected = rag_pipeline._select_sufficient_evidence(
        "Which logins are allowed without MFA?",
        [blocked_without],
    )
    diag = MODULE._diagnostic_stage(
        retrieved=[blocked_without],
        authorized=[blocked_without],
        distance_filtered=[blocked_without],
        evidence=selected,
        prompt=selected,
    )

    assert selected == []
    assert diag["distance_filter_count"] == 1
    assert diag["evidence_gate_count"] == 0
    assert diag["classification"] == "evidence_gate_removed_candidates"


def test_diagnostic_stage_tracks_interrogative_passive_prohibition_rejection():
    from langchain_core.documents import Document
    import src.rag_pipeline as rag_pipeline

    shared_roles = [
        "soc_analyst",
        "security_engineer",
        "it_operations",
        "super_admin",
    ]
    allowed_contradiction = Document(
        page_content="Logins without MFA are allowed during outages.",
        metadata={
            "source": "Cybersecurity_Knowledge_Base_RAG_V2.pdf",
            "page_number": 9,
            "chunk_index": 0,
            "similarity_distance": 0.22,
            "access_scope": "shared",
            "allowed_roles": shared_roles,
            "classification_status": "approved",
        },
    )
    selected = rag_pipeline._select_sufficient_evidence(
        "Why are logins without MFA blocked?",
        [allowed_contradiction],
    )
    diag = MODULE._diagnostic_stage(
        retrieved=[allowed_contradiction],
        authorized=[allowed_contradiction],
        distance_filtered=[allowed_contradiction],
        evidence=selected,
        prompt=selected,
    )

    assert selected == []
    assert diag["distance_filter_count"] == 1
    assert diag["evidence_gate_count"] == 0
    assert diag["classification"] == "evidence_gate_removed_candidates"
