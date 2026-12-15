
"""Role-based RAG pipeline for KRYPTRION."""

import inspect
import logging
import math
import os
import re
from dataclasses import dataclass
from numbers import Real

from langchain_groq import ChatGroq
from langchain_openai import ChatOpenAI

from src.access_control import (
    authorize_user,
    filter_authorized_documents,
    normalize_role,
)
from src.config import settings
from src.diagnostics import (
    PipelineStageError,
    extract_safe_error_context,
    format_safe_error_fields,
    format_safe_llm_event,
)
from src.prompts import build_rag_prompt
from src.retriever import retrieve_documents
from src.vector_store import SupabaseVectorStore


logger = logging.getLogger(__name__)

_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "been", "being", "between",
    "but", "by", "can", "could", "did", "do", "does", "done", "each",
    "either", "etc", "for", "from", "get", "give", "given", "had", "has",
    "have", "having", "how", "i", "if", "in", "into", "is",
    "it", "its", "just", "may", "me", "might", "mine", "more", "most",
    "must", "my", "no", "not", "of", "on", "one", "only", "or", "other",
    "our", "ours", "out", "over", "own", "same", "should", "so", "some",
    "such", "than", "that", "the", "their", "them", "then", "there", "these",
    "they", "this", "those", "through", "to", "too", "under", "until", "up",
    "us", "use", "used", "using", "very", "was", "we", "were", "what",
    "when", "where", "whether", "which", "while", "who", "whom", "why",
    "will", "with", "within", "without", "would", "you", "your", "yours",
})

_FRAMING_TERMS = frozenset({
    "absent", "answer", "authorized", "based", "clarify", "compare", "content",
    "corpus", "cover", "covered", "covers", "describe", "described", "differ",
    "difference", "different", "discuss", "discussed", "document",
    "documented", "documentation", "existing", "explain", "first", "follow",
    "followed", "following", "follows", "general", "guidance", "here",
    "identif", "information", "intended", "kryptrion", "mak", "make",
    "material", "mean", "mention", "part", "parts", "perform", "previou",
    "previous", "principle", "principles", "reference", "references",
    "regularly", "role", "roles", "say", "said", "section", "specific",
    "state", "step", "steps", "supplied", "system", "tell", "three", "two",
    "versus", "vs",
})

_REPORTING_VERBS = frozenset({
    "describe", "described", "discuss", "discussed", "explain", "mean",
    "mention", "said", "say", "state", "tell",
})

_META_STUB_WORDS = frozenset({
    "above", "below", "discuss", "discussed", "here", "mention", "mentioned",
})

_STEM_IRREGULARS = {
    "analyses": "analyz", "analysis": "analyz", "analyze": "analyz",
    "analyzing": "analyz", "analysts": "analyst", "answers": "answer",
    "answered": "answer", "answering": "answer", "approvals": "approv",
    "approved": "approv", "approve": "approv", "approving": "approv",
    "authorizations": "authoriz", "authorization": "authoriz",
    "authorized": "authoriz", "authorize": "authoriz",
    "classifications": "classif", "classification": "classif",
    "classified": "classif", "classify": "classif", "collections": "collect",
    "collected": "collect", "collecting": "collect", "collects": "collect",
    "confidentiality": "confidential", "decisions": "decid",
    "decision": "decid", "decide": "decid", "deciding": "decid",
    "detections": "detect", "detection": "detect", "detected": "detect",
    "detecting": "detect", "detects": "detect", "documents": "document",
    "documented": "document", "documentation": "document",
    "endpoints": "endpoint", "evaluates": "evaluat", "evaluations": "evaluat",
    "evaluation": "evaluat", "evaluated": "evaluat", "evaluate": "evaluat",
    "evidences": "evidenc", "evidence": "evidenc", "failures": "fail",
    "failed": "fail", "failing": "fail", "fails": "fail",
    "follow": "follow", "followed": "follow", "following": "follow",
    "follows": "follow",
    "guideline": "guidelin", "guidelines": "guidelin",
    "identifies": "identif", "identified": "identif",
    "identifier": "identif", "identifiers": "identif",
    "identify": "identif", "identifying": "identif",
    "incidents": "incident", "investigations": "investigat",
    "investigation": "investigat", "investigated": "investigat",
    "investigating": "investigat", "investigate": "investigat",
    "limitations": "limit", "limitation": "limit",
    "logins": "login", "login": "login", "logs": "log",
    "management": "manag", "managed": "manag", "managing": "manag",
    "manage": "manag", "mitigates": "mitigat", "mitigate": "mitigat",
    "monitors": "monitor", "monitored": "monitor",
    "monitoring": "monitor", "operations": "operat", "operational": "operat",
    "operate": "operat", "operating": "operat", "operators": "operat",
    "permissions": "permit", "permission": "permit", "permitted": "permit",
    "permit": "permit", "principles": "principl", "principle": "principl",
    "procedures": "procedur", "procedure": "procedur",
    "processes": "process", "processing": "process",
    "protections": "protect", "protection": "protect",
    "protected": "protect", "protecting": "protect", "protects": "protect",
    "questions": "question", "question": "question",
    "recommendations": "recommend", "recommendation": "recommend",
    "recommended": "recommend", "recommend": "recommend",
    "references": "reference", "reference": "reference",
    "repeated": "repeat", "repeatedly": "repeat", "repeats": "repeat",
    "repeat": "repeat", "requirements": "requir", "required": "requir",
    "requires": "requir", "require": "requir", "responses": "respond",
    "response": "respond", "responded": "respond", "responding": "respond",
    "responds": "respond", "responsibilities": "responsib",
    "responsibility": "responsib", "responsible": "responsib",
    "restrictions": "restrict", "restriction": "restrict",
    "retrievals": "retriev", "retrieval": "retriev",
    "retrieved": "retriev", "retrieve": "retriev", "reviews": "review",
    "reviewed": "review", "reviewing": "review", "sections": "section",
    "section": "section", "signins": "signin", "signin": "signin",
    "steps": "step", "step": "step", "successful": "success",
    "successfully": "success", "success": "success", "triaging": "triag",
    "triaged": "triag", "triage": "triag", "vulnerabilities": "vulnerab",
    "vulnerability": "vulnerab", "vulnerable": "vulnerab",
    "workflows": "workflow", "workflow": "workflow",
}

_CONCEPT_EXPANSIONS = {
    "edr": {
        "endpoint detection and response",
        "endpoint detection response",
        "endpoint monitoring",
    },
    "cia": {"confidentiality", "integrity", "availability"},
    "mfa": {"multifactor authentication", "multi factor authentication"},
    "cve": {"common vulnerabilities and exposures"},
    "cvss": {"common vulnerability scoring system"},
    "soc": {"security operations center"},
    "rag": {"retrieval augmented generation"},
    "siem": {"security information and event management"},
    "rbac": {
        "role based access control",
        "role-based access control",
        "access control",
    },
    "rls": {
        "row level security",
        "row-level security",
    },
    "login": {"signin", "sign in", "authentication"},
    "workflow": {"triage", "process", "procedure", "step"},
    "strategy": {"guidelin", "guideline"},
    "guidelin": {"strategy"},
    "audience": {"intended audience", "for that role only", "users whose"},
    "chatbot": {"assistant", "copilot"},
    "automatic": {"automatically"},
    "protect": {"limit access", "limits access", "keep", "keeps", "safeguard", "safeguards"},
}

_MIN_COMBINED_ANCHOR_COVERAGE = 0.60
_INDIVIDUALLY_SUFFICIENT_COVERAGE = 0.65
_STRONG_ANCHOR_COVERAGE = 0.75
_MIN_BEST_SINGLE_CHUNK_COVERAGE = 0.40

_ROLE_PHRASES = (
    "soc analyst",
    "security engineer",
    "it operations",
    "super admin",
)
_ROLE_SECTION_MAP = {
    "soc analyst": "2",
    "security engineer": "3",
    "it operations": "4",
    "super admin": "5",
}
_SECTION_ROLE_MAP = {section: role for role, section in _ROLE_SECTION_MAP.items()}

_COUNT_WORDS = {
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
}
_COUNTABLE_NOUN_STEMS = frozenset({
    "question", "part", "step", "component", "pillar", "role", "action",
    "metric", "group", "item", "rule", "principl", "factor", "stage",
    "phase", "type", "trigger", "category", "signal", "element", "control",
    "function", "requir",
})

_CONTRACTION_REPLACEMENTS = (
    (r"\bcannot\b", "can not"),
    (r"\bcan't\b", "can not"),
    (r"\bmustn't\b", "must not"),
    (r"\bshouldn't\b", "should not"),
    (r"\bwouldn't\b", "would not"),
    (r"\bcouldn't\b", "could not"),
    (r"\bdoesn't\b", "does not"),
    (r"\bdon't\b", "do not"),
    (r"\bdidn't\b", "did not"),
    (r"\bisn't\b", "is not"),
    (r"\baren't\b", "are not"),
    (r"\bwon't\b", "will not"),
    (r"\bhasn't\b", "has not"),
    (r"\bhaven't\b", "have not"),
    (r"\bmayn't\b", "may not"),
)

_YES_NO_PREFIX_RE = re.compile(
    r"^(?:can|could|does|do|did|is|are|was|were|may|must|should|will|would|has|have)\b"
)
_NEGATION_CUE_RE = re.compile(
    r"\b(?:not|no|never|neither|nor|unable|prohibit(?:s|ed)?|forbid(?:s|den)?|refus(?:es|ed)?|den(?:y|ies|ied)|lacks?)\b"
)
_PASSIVE_PROHIBITION_RE = re.compile(
    r"\b(?:is|are|was|were|be|been|remains?|stay(?:s)?)\s+"
    r"(?:(?:currently|strictly|explicitly|automatically|always|generally)\s+)?"
    r"(?:blocked|disallowed|unauthorized|rejected|restricted(?!\s+(?:to|only|by\s+role)))\b"
    r"|\bdisallowed\s+without\b"
)
_SPLIT_PASSIVE_PROHIBITION_Q_RE = re.compile(
    r"^(?:(?:why|when|where|how|what)\s+)?(?:is|are|was|were)\b.{1,80}"
    r"\b(?:blocked|disallowed|unauthorized|rejected|restricted(?!\s+(?:to|only|by\s+role)))(?:\b|$)"
)
_EXCLUSIVITY_CUE_RE = re.compile(
    r"\b(?:only|exclusively|solely|exclusive\s+to|no\s+other\s+role|restricted\s+to|limited\s+to)\b"
)
_BROAD_ACCESS_RE = re.compile(
    r"\b(?:not\s+only|all\s+roles|every\s+role|any\s+role|anyone|all\s+users|every\s+user|not\s+limited\s+to|other\s+roles\s+as\s+well)\b"
)
_CONTRAST_SPLIT_RE = re.compile(
    r"\b(?:while|whereas|unlike|versus|vs\.?|but|in\s+contrast(?:\s+to)?|rather\s+than|on\s+the\s+other\s+hand|however)\b"
)
_EXPLANATORY_CUE_RE = re.compile(
    r"(?:\b(?:is|are|was|were|means?|refers?\s+to|provides?|defines?|communicates?|measures?|scores?|identifies?|names?|protects?|limits?|collects?|calculates?|evaluates?|focuses?|describes?|explains?|determines?|represents?|serves?|assigns?|allows?|enables?|restricts?|prevents?|adds?|introduces?|supports?|implements?|used\s+(?:to|for)|framework|system|identifier|scoring|metric|process|practice|mechanism)\b|:|\s-\s)"
)
_COMPARISON_PATTERNS = (
    re.compile(r"\bdifferences?\s+between\s+(.+?)\s+and\s+([^?.!]+)"),
    re.compile(r"\bdistinguish(?:es|ing)?\s+(?:between\s+)?(.+?)\s+(?:and|from)\s+([^?.!]+)"),
    re.compile(r"\bcompare\s+(.+?)\s+(?:and|with|to|vs\.?|versus)\s+([^?.!]+)"),
    re.compile(r"\bhow\s+(?:does|do)\s+(.+?)\s+compare\s+(?:to|with)\s+([^?.!]+)"),
    re.compile(r"\bhow\s+(?:is|are)\s+(.+?)\s+and\s+(.+?)\s+different\b"),
    re.compile(r"\bhow\s+(?:does|do)\s+(.+?)\s+and\s+(.+?)\s+differ\b"),
    re.compile(r"\bhow\s+(?:does|do)\s+(.+?)\s+differ\s+from\s+([^?.!]+)"),
    re.compile(
        r"\b([a-z0-9_]+(?:\s+[a-z0-9_]+){0,2})\s+(?:vs\.?|versus)\s+([a-z0-9_]+(?:\s+[a-z0-9_]+){0,2})\b"
    ),
)
_DECIMAL_NON_HEADING_RE = re.compile(
    r"\b\d+(?:\.\d+){2,3}\b"
    r"|\b(?:cvss|ver|version|release|score|metric|threshold|latency|rate|ratio|priority|severity|weight|level|tier|figure|fig|table|port|step|rule|v)\s+v?\d+\.\d+\b"
    r"|\bv\d+\.\d+\b"
    r"|\b\d+\.0\b"
)

_COHERENCE_GENERIC_TERMS = frozenset({
    "across", "also", "another", "around", "because", "before", "both",
    "check", "cover", "covered", "covers", "during", "each", "ensure",
    "ensures", "even", "every", "follow", "follows", "found", "handle",
    "handles", "help", "helps", "important", "include", "included",
    "includes", "including", "instead", "keep", "keeps", "many", "need",
    "often", "provide", "provided", "provides", "require", "required",
    "requires", "review", "reviews", "several", "should", "since",
    "specific", "still", "support", "supports", "together", "track",
    "tracks", "used", "using", "various", "well", "whether",
})
_ROLE_TOKEN_STEMS = frozenset({
    "soc", "analyst", "secur", "engin", "it", "operat", "super", "admin",
    "soc_analyst", "security_engineer", "it_operations", "super_admin",
})
_COLON_METADATA_LABELS = frozenset({
    "author", "caution", "date", "important", "note", "page", "scope statement",
    "section", "source", "status", "tip", "title", "version", "warning",
})
_CONTAINMENT_PARAPHRASES = frozenset({
    "isolate", "isol", "quarantine", "quarantin", "segment", "disconnect",
    "disable", "disabl", "revoke", "revok", "reset", "lockdown",
    "compromis", "evidenc",
})
_REMEDIATION_PARAPHRASES = frozenset({
    "patch", "mitigate", "mitigat", "upgrade", "upgrad", "fix",
    "reconfigure", "reconfigur", "remove", "remov",
})
_INVESTIGATION_PARAPHRASES = frozenset({
    "evidenc", "log", "telemetry", "timeline", "pivot", "correlate",
    "correlat", "triag", "analyz",
})
_DETECTION_PARAPHRASES = frozenset({
    "alert", "monitor", "siem", "edr", "sensor", "rule", "ioc",
})
_AUTH_PARAPHRASES = frozenset({
    "mfa", "password", "credential", "login", "signin", "token",
})
_BULLET_CONCEPT_PARAPHRASES = {
    "contain": _CONTAINMENT_PARAPHRASES,
    "containment": _CONTAINMENT_PARAPHRASES,
    "remediat": _REMEDIATION_PARAPHRASES,
    "remediation": _REMEDIATION_PARAPHRASES,
    "investigat": _INVESTIGATION_PARAPHRASES,
    "investigation": _INVESTIGATION_PARAPHRASES,
    "detect": _DETECTION_PARAPHRASES,
    "detection": _DETECTION_PARAPHRASES,
    "authent": _AUTH_PARAPHRASES,
    "authentication": _AUTH_PARAPHRASES,
}
_STEP_IMPERATIVE_VERBS = frozenset({
    "approve", "assess", "build", "check", "classify", "collect", "confirm",
    "contain", "correlate", "create", "deploy", "document", "escalate",
    "identify", "isolate", "monitor", "normalise", "normalize", "patch",
    "pivot", "prioritise", "prioritize", "read", "record", "reject",
    "remediate", "review", "schedule", "test", "triage", "update",
    "validate", "verify",
})
_STEP_SEQUENCE_CUES_RE = re.compile(
    r"\b(?:first|second|third|fourth|next|then|finally|step\s+[1-9])\b"
)


@dataclass(frozen=True)
class _ClausePolarity:
    """Normalized clause-level polarity and topical predicate stems."""

    text: str
    has_negation: bool
    has_passive_prohibition: bool
    has_only: bool
    affirms_broad: bool
    without_targets: frozenset[str]
    topic_stems: frozenset[str]


@dataclass(frozen=True)
class _QuestionRequirements:
    """Structured content, comparison, polarity, count, and structural criteria."""

    stems: set[str]
    anchors: list[str]
    structural: list[tuple[str, str]]
    comparison_pairs: list[tuple[frozenset[str], frozenset[str]]]
    count_requirements: list[tuple[int, str]]
    polarity_clauses: tuple[_ClausePolarity, ...]
    is_yes_no: bool
    has_question_negation: bool
    is_open_capability_query: bool = False


def _stem_token(token: str) -> str:
    """Apply conservative English inflection normalization."""
    if token in _STEM_IRREGULARS:
        return _STEM_IRREGULARS[token]
    if len(token) > 5 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 5 and token.endswith("ing"):
        return token[:-3]
    if len(token) > 4 and token.endswith("ed"):
        return token[:-2]
    if len(token) > 4 and token.endswith(("shes", "ches", "xes", "zes", "sses")):
        return token[:-2]
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def _expand_contractions(text: str) -> str:
    """Normalize negated modal contractions while keeping meaning intact."""
    expanded = text
    for pattern, replacement in _CONTRACTION_REPLACEMENTS:
        expanded = re.sub(pattern, replacement, expanded)
    return expanded


def _normalize_evidence_text(text: str) -> tuple[str, list[str], list[str], set[str]]:
    """Normalize text and return (cleaned_text, raw_tokens, stemmed_tokens, stem_set)."""
    cleaned = (
        text.lower()
        .replace("\u2011", "-")
        .replace("\u2013", " ")
        .replace("\u2014", " ")
    )
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(
        r"\bit_op\s+(?:erations|e\s+rations)(_knowledge)?\b",
        lambda match: "it_operations" + (match.group(1) or ""),
        cleaned,
    )
    cleaned = re.sub(
        r"\bsup\s+er_admin(_knowledge)?\b",
        lambda match: "super_admin" + (match.group(1) or ""),
        cleaned,
    )
    cleaned = re.sub(
        r"\bsecurity_engine\s+er(_knowledge)?\b",
        lambda match: "security_engineer" + (match.group(1) or ""),
        cleaned,
    )
    cleaned = re.sub(
        r"\bsoc_anal\s+yst(_knowledge)?\b",
        lambda match: "soc_analyst" + (match.group(1) or ""),
        cleaned,
    )
    cleaned = re.sub(r"\bp\s+rop\s+osed\b", "proposed", cleaned)
    cleaned = re.sub(r"\bp\s+latform:he\s+alth_read\b", "platform:health_read", cleaned)
    cleaned = re.sub(r"\badmin_govern_user_p\s+rofile\b", "admin_govern_user_profile", cleaned)
    cleaned = re.sub(r"\baggre\s+gate_rp\s+c\b", "aggregate_rpc", cleaned)
    cleaned = re.sub(r"\balert\s*:read_scop\s+ed_only\b", "alert:read_scoped_only", cleaned)
    cleaned = re.sub(r"detec\s+tion_imp\s+rovement", "detection_improvement", cleaned)
    cleaned = re.sub(r"cyberop\s+s", "cyberops", cleaned)
    cleaned = re.sub(r"up\s+date_p\s+olicy", "update_policy", cleaned)
    raw_tokens = re.findall(r"[a-z0-9_]+", cleaned)
    stemmed_tokens = [_stem_token(token) for token in raw_tokens]
    return cleaned, raw_tokens, stemmed_tokens, set(stemmed_tokens)


def _collapse_whitespace(text: str) -> str:
    """Collapse newlines and spaces into single spaces for phrase scanning."""
    return re.sub(r"\s+", " ", text).strip()


def _content_stems(text: str, exclude_framing: bool = True) -> set[str]:
    """Extract non-stopword normalized stems from a short text fragment."""
    _, raw_tokens, stemmed_tokens, _ = _normalize_evidence_text(text)
    stems: set[str] = set()
    for raw_token, stemmed in zip(raw_tokens, stemmed_tokens):
        if raw_token in _STOPWORDS or stemmed in _STOPWORDS or len(stemmed) <= 1:
            continue
        if exclude_framing and (raw_token in _FRAMING_TERMS or stemmed in _FRAMING_TERMS):
            continue
        stems.add(stemmed)
    return stems


def _anchor_matches_text(anchor: str, single_line: str, stem_set: set[str]) -> bool:
    """Return True if an anchor or its domain concept expansion matches the text."""
    if anchor in stem_set or anchor in single_line:
        return True
    expansions = _CONCEPT_EXPANSIONS.get(anchor)
    if expansions is not None:
        if anchor == "cia":
            return (
                sum(
                    1
                    for expansion in expansions
                    if expansion in single_line or _stem_token(expansion) in stem_set
                )
                >= 2
            )
        if any(
            expansion in single_line or _stem_token(expansion) in stem_set
            for expansion in expansions
        ):
            return True
    for key, group_expansions in _CONCEPT_EXPANSIONS.items():
        if (
            anchor in group_expansions
            or any(anchor in expansion.split() for expansion in group_expansions)
        ) and (key in stem_set or key in single_line):
            return True
    return False


def _extract_clause_polarities(
    text: str,
    allow_interrogative_passive: bool = False,
) -> tuple[_ClausePolarity, ...]:
    """Split text into clauses and extract negation, without, and exclusivity cues."""
    cleaned, _, _, _ = _normalize_evidence_text(text)
    expanded = _expand_contractions(_collapse_whitespace(cleaned))
    raw_clauses = re.split(
        r"[.!?\n;:]+|\b(?:but|whereas|while|however|so\s+that|in\s+order\s+(?:that|to)|because)\b"
        r"|,\s+(?:and|or)\s+(?=(?:has|have|had)\s+no\b)",
        expanded,
    )
    clauses: list[_ClausePolarity] = []
    for raw_clause in raw_clauses:
        clause = raw_clause.strip()
        if not clause:
            continue
        clause_for_neg = re.sub(r"\bnot\s+only\b", "not_only", clause)
        has_negation = bool(_NEGATION_CUE_RE.search(clause_for_neg))
        has_passive_prohibition = bool(
            _PASSIVE_PROHIBITION_RE.search(clause)
            or (
                allow_interrogative_passive
                and _SPLIT_PASSIVE_PROHIBITION_Q_RE.search(clause)
            )
        )
        has_not_only = "not_only" in clause_for_neg
        has_only = (not has_not_only) and bool(_EXCLUSIVITY_CUE_RE.search(clause))
        affirms_broad = bool(_BROAD_ACCESS_RE.search(clause))

        without_targets: set[str] = set()
        for match in re.finditer(
            r"\bwithout\s+(?:(?:any|an|a|the|prior|explicit|valid|human)\s+){0,2}([a-z0-9_]+)\b",
            clause,
        ):
            target = _stem_token(match.group(1))
            if target and match.group(1) not in _STOPWORDS and len(target) > 1:
                without_targets.add(target)

        raw_tokens = re.findall(r"[a-z0-9_]+", clause)
        stemmed_tokens = [_stem_token(tok) for tok in raw_tokens]
        topic_stems = {
            stemmed
            for raw_tok, stemmed in zip(raw_tokens, stemmed_tokens)
            if raw_tok not in _STOPWORDS
            and stemmed not in _STOPWORDS
            and len(stemmed) > 1
        }
        clauses.append(
            _ClausePolarity(
                text=clause,
                has_negation=has_negation,
                has_passive_prohibition=has_passive_prohibition,
                has_only=has_only,
                affirms_broad=affirms_broad,
                without_targets=frozenset(without_targets),
                topic_stems=frozenset(topic_stems),
            )
        )
    return tuple(clauses)


def _normalize_phase_comparison_tokens(text: str) -> str:
    """Preserve Phase I vs Phase II as distinct comparison tokens."""
    normalized = re.sub(r"\bphase\s+(?:i|1)\b", "phase_1", text)
    normalized = re.sub(r"\bphase\s+(?:ii|2)\b", "phase_2", normalized)
    return normalized


def _normalize_comparison_side(raw_span: str) -> frozenset[str]:
    """Extract core identifying stems for one compared concept, tolerating trailing modifiers."""
    stems = _content_stems(_normalize_phase_comparison_tokens(raw_span))
    if not stems:
        return frozenset()
    concept_keys = {stem for stem in stems if stem in _CONCEPT_EXPANSIONS}
    if len(concept_keys) == 1 and len(stems) <= 2:
        return frozenset(concept_keys)
    return frozenset(stems)


def _extract_comparison_pairs(
    single_line_question: str,
) -> list[tuple[frozenset[str], frozenset[str]]]:
    """Extract pairs of concepts explicitly compared in the question."""
    pairs: list[tuple[frozenset[str], frozenset[str]]] = []
    for pattern in _COMPARISON_PATTERNS:
        for match in pattern.finditer(single_line_question):
            left_raw = match.group(1)
            right_raw = re.sub(
                r"\s+\b(?:in|for|on|under|within|regarding|according)\b.*$",
                "",
                match.group(2),
            )
            left_stems = _normalize_comparison_side(left_raw)
            right_stems = _normalize_comparison_side(right_raw)
            if left_stems and right_stems and left_stems != right_stems:
                pair = (left_stems, right_stems)
                if pair not in pairs:
                    pairs.append(pair)
    return pairs


def _extract_count_requirements(
    raw_tokens: list[str],
    stemmed_tokens: list[str],
) -> list[tuple[int, str]]:
    """Extract explicit countable item expectations like 'four questions' or 'three parts'."""
    requirements: list[tuple[int, str]] = []
    skip_preceding = {"section", "phase", "page", "version", "tier", "v"}
    total = len(raw_tokens)
    for index, raw_tok in enumerate(raw_tokens):
        if raw_tok in _COUNT_WORDS:
            count = _COUNT_WORDS[raw_tok]
        elif raw_tok.isdigit() and 2 <= int(raw_tok) <= 8:
            count = int(raw_tok)
        else:
            continue

        if index > 0 and raw_tokens[index - 1] in skip_preceding:
            continue

        for offset in range(1, min(4, total - index)):
            candidate_stem = stemmed_tokens[index + offset]
            if candidate_stem in _COUNTABLE_NOUN_STEMS:
                req = (count, candidate_stem)
                if req not in requirements:
                    requirements.append(req)
                break
    return requirements


_OPEN_CAPABILITY_PREFIX_RE = re.compile(r"^(?:what|which|who)\b")
_OPEN_CAPABILITY_STEMS = frozenset({
    "access", "permit", "capab", "responsib", "boundari", "role",
    "work", "architecture", "scope", "govern",
})
_EVIDENCE_LABEL_BOILERPLATE_RE = re.compile(
    r"evidence\s+labels:\s*\[general\][^.]*\."
    r"|\[(?:phase\s+(?:i{1,2}|[12])\s+proposed|kryptrion-(?:documented|unspecified)|general)\]"
)


_ANCHOR_CORPUS_NAV_RE = re.compile(
    r"\bshared\s+(?:reference|knowledge|document|documents|corpus|base|kb)"
    r"(?:\s+(?:base|documents?|kb))?\b"
)
_ANCHOR_GENERIC_KEY_MODIFIER_RE = re.compile(
    r"\bkey\s+(?=(?:cybersecurity|security|concept|concepts|principle|principles|"
    r"practice|practices|topic|topics|point|points|takeaway|takeaways|"
    r"responsib\w*|dut(?:y|ies)|control|controls)\b)"
)


def _strip_anchor_navigation_phrases(single_line: str) -> str:
    """Remove generic corpus-navigation phrases and 'key <topic>' modifiers for anchor extraction."""
    stripped = _ANCHOR_CORPUS_NAV_RE.sub(" ", single_line)
    stripped = _ANCHOR_GENERIC_KEY_MODIFIER_RE.sub(" ", stripped)
    return _collapse_whitespace(stripped)


def _extract_question_requirements(
    question: str,
    user_role: str | None = None,
) -> _QuestionRequirements:
    """Extract normalized stems, anchors, structural, comparison, count, and polarity cues."""
    active_question = re.split(
        r"\bprevious\s+answer\s*:",
        question,
        maxsplit=1,
        flags=re.IGNORECASE,
    )[0]
    cleaned, raw_tokens, stemmed_tokens, stem_set = _normalize_evidence_text(
        active_question
    )
    single_line = _collapse_whitespace(cleaned)

    structural: list[tuple[str, str]] = []
    for match in re.finditer(r"\bsection\s+(\d+)\b", single_line):
        structural.append(("section", match.group(1)))
    for match in re.finditer(r"\bphase\s+(i{1,2}|[12])\b", single_line):
        phase = "1" if match.group(1) in ("i", "1") else "2"
        structural.append(("phase", phase))
    for role_phrase in _ROLE_PHRASES:
        if role_phrase in single_line or role_phrase.replace(" ", "_") in single_line:
            structural.append(("role_phrase", role_phrase))
    if "data flow" in single_line:
        structural.append(("exact_phrase", "data flow"))

    comparison_pairs = _extract_comparison_pairs(single_line)
    count_requirements = _extract_count_requirements(raw_tokens, stemmed_tokens)
    polarity_clauses = _extract_clause_polarities(
        active_question, allow_interrogative_passive=True
    )
    is_yes_no = bool(_YES_NO_PREFIX_RE.match(single_line))
    has_question_negation = any(
        clause.has_negation or bool(clause.without_targets)
        for clause in polarity_clauses
    )

    anchor_source = _strip_anchor_navigation_phrases(single_line)
    _, anchor_raw_tokens, anchor_stemmed_tokens, _ = _normalize_evidence_text(
        anchor_source
    )

    anchors: list[str] = []
    for raw_token, stemmed in zip(anchor_raw_tokens, anchor_stemmed_tokens):
        if (
            raw_token in _STOPWORDS
            or stemmed in _STOPWORDS
            or raw_token in _FRAMING_TERMS
            or stemmed in _FRAMING_TERMS
            or len(stemmed) <= 1
        ):
            continue
        if stemmed not in anchors:
            anchors.append(stemmed)

    if not anchors:
        for raw_token, stemmed in zip(raw_tokens, stemmed_tokens):
            if (
                raw_token not in _STOPWORDS
                and stemmed not in _STOPWORDS
                and raw_token not in _REPORTING_VERBS
                and stemmed not in _REPORTING_VERBS
                and len(stemmed) > 1
                and stemmed not in anchors
            ):
                anchors.append(stemmed)

    if (
        not anchors
        and user_role is not None
        and _OPEN_CAPABILITY_PREFIX_RE.match(single_line)
        and re.search(r"\b(?:can|may)\b", single_line)
    ):
        resolved_role = normalize_role(user_role)
        if resolved_role is not None:
            anchors = [
                _stem_token(part)
                for part in resolved_role.split("_")
                if len(part) > 1
            ]

    is_open_capability_query = bool(
        _OPEN_CAPABILITY_PREFIX_RE.match(single_line)
        and (
            bool(set(anchors) & _OPEN_CAPABILITY_STEMS)
            or re.search(r"\b(?:what|which)\s+(?:can|may)\b", single_line)
        )
    )

    return _QuestionRequirements(
        stems=stem_set,
        anchors=anchors,
        structural=structural,
        comparison_pairs=comparison_pairs,
        count_requirements=count_requirements,
        polarity_clauses=polarity_clauses,
        is_yes_no=is_yes_no,
        has_question_negation=has_question_negation,
        is_open_capability_query=is_open_capability_query,
    )


def _clause_matches_any_side(
    side_stems: frozenset[str],
    clause_single_line: str,
    clause_stem_set: set[str],
) -> bool:
    """Return True if all concept stems of one comparison side appear in the clause."""
    return all(
        _anchor_matches_text(stem, clause_single_line, clause_stem_set)
        for stem in side_stems
    )


def _expand_coordinated_subclauses(
    subclauses: list[str],
    left_stems: frozenset[str],
    right_stems: frozenset[str],
) -> list[str]:
    """Split 'A <verb> X and B <verb> Y' only when both halves explain distinct sides."""
    expanded: list[str] = []
    for sub in subclauses:
        stripped = sub.strip()
        if not stripped:
            continue
        if " and " not in stripped:
            expanded.append(stripped)
            continue
        and_parts = re.split(r"\s+and\s+", stripped)
        if len(and_parts) != 2:
            expanded.append(stripped)
            continue
        part_a, part_b = and_parts[0].strip(), and_parts[1].strip()
        phase_a = _normalize_phase_comparison_tokens(part_a)
        phase_b = _normalize_phase_comparison_tokens(part_b)
        _, _, _, set_a = _normalize_evidence_text(phase_a)
        _, _, _, set_b = _normalize_evidence_text(phase_b)
        a_left = _clause_matches_any_side(left_stems, phase_a, set_a)
        a_right = _clause_matches_any_side(right_stems, phase_a, set_a)
        b_left = _clause_matches_any_side(left_stems, phase_b, set_b)
        b_right = _clause_matches_any_side(right_stems, phase_b, set_b)
        if ((a_left and not a_right and b_right and not b_left) or (
            a_right and not a_left and b_left and not b_right
        )) and _EXPLANATORY_CUE_RE.search(part_a) and _EXPLANATORY_CUE_RE.search(part_b):
            expanded.extend([part_a, part_b])
        else:
            expanded.append(stripped)
    return expanded


def _collect_comparison_predicates(
    texts: list[str],
    left_stems: frozenset[str],
    right_stems: frozenset[str],
) -> tuple[set[str], set[str]]:
    """Collect explanatory predicate stems per side across isolated subclauses."""
    left_preds: set[str] = set()
    right_preds: set[str] = set()

    for text in texts:
        cleaned, _, _, _ = _normalize_evidence_text(text)
        sentences = re.split(r"[.!?\n;]+", cleaned)

        for sentence in sentences:
            sent_single = _collapse_whitespace(sentence)
            if not sent_single:
                continue
            parts = _CONTRAST_SPLIT_RE.split(sent_single)
            parts = _expand_coordinated_subclauses(parts, left_stems, right_stems)
            for subclause in parts:
                sub = subclause.strip()
                if not sub:
                    continue
                phase_sub = _normalize_phase_comparison_tokens(sub)
                _, raw_toks, stemmed_toks, sub_stem_set = _normalize_evidence_text(phase_sub)
                has_left = _clause_matches_any_side(left_stems, phase_sub, sub_stem_set)
                has_right = _clause_matches_any_side(right_stems, phase_sub, sub_stem_set)
                if (has_left and has_right) or (not has_left and not has_right):
                    continue

                pred_stems = {
                    stemmed
                    for raw_tok, stemmed in zip(raw_toks, stemmed_toks)
                    if raw_tok not in _STOPWORDS
                    and stemmed not in _STOPWORDS
                    and raw_tok not in _FRAMING_TERMS
                    and stemmed not in _FRAMING_TERMS
                    and stemmed not in _META_STUB_WORDS
                    and stemmed not in left_stems
                    and stemmed not in right_stems
                    and len(stemmed) > 1
                }
                if len(pred_stems) >= 2 and _EXPLANATORY_CUE_RE.search(sub):
                    if has_left:
                        left_preds |= pred_stems
                    else:
                        right_preds |= pred_stems

    return left_preds, right_preds


def _chunk_supports_comparison_pair(
    text: str,
    left_stems: frozenset[str],
    right_stems: frozenset[str],
) -> bool:
    """Reject chunks mentioning both compared concepts without explaining either one."""
    left_preds, right_preds = _collect_comparison_predicates(
        [text], left_stems, right_stems
    )
    return bool(left_preds) or bool(right_preds)


def _has_comparison_support(
    comparison_pairs: list[tuple[frozenset[str], frozenset[str]]],
    texts: list[str],
) -> bool:
    """Verify selected evidence explains both compared concepts and distinguishes them."""
    for left_stems, right_stems in comparison_pairs:
        left_preds, right_preds = _collect_comparison_predicates(
            texts, left_stems, right_stems
        )
        if len(left_preds) < 2 or len(right_preds) < 2:
            return False
        if not (left_preds - right_preds) or not (right_preds - left_preds):
            return False
    return True


def _count_adjacent_questions(cleaned: str) -> int:
    """Count the longest consecutive run of interrogative list questions."""
    segments = [
        seg.strip()
        for seg in re.split(r"(?<=[.!?])\s+|\n+", cleaned)
        if seg.strip()
    ]
    max_run = 0
    current_run = 0
    for seg in segments:
        if "?" in seg:
            q_parts = [
                part.strip()
                for part in re.findall(r"[^.!?\n;]+?\?", _collapse_whitespace(seg))
                if len(re.findall(r"[a-z0-9]+", part)) >= 3
                and not re.search(
                    r"\b(?:what|which)\s+(?:two|three|four|five|six|seven|eight)\s+questions?\b",
                    part,
                )
            ]
            if q_parts:
                current_run += len(q_parts)
                max_run = max(max_run, current_run)
                continue
        if seg.endswith(".") and len(_content_stems(seg)) >= 2:
            current_run = 0
    return max_run


def _bullets_are_topic_grounded(
    bullet_bodies: list[str],
    anchor_set: set[str],
) -> bool:
    """Require bullet bodies themselves (not an intro header) to match the question topic."""
    if not anchor_set:
        return True
    bodies_text = " ".join(bullet_bodies)
    _, _, _, body_stems = _normalize_evidence_text(bodies_text)
    bodies_single_line = _collapse_whitespace(bodies_text)
    if any(
        _anchor_matches_text(anchor, bodies_single_line, body_stems)
        for anchor in anchor_set
    ):
        return True

    # Support cybersecurity concept paraphrases across bullet bodies without intro fallback.
    paraphrase_targets: set[str] = set()
    for anchor in anchor_set:
        paraphrase_targets |= _BULLET_CONCEPT_PARAPHRASES.get(anchor, frozenset())
    if not paraphrase_targets:
        return False

    matched_bullets = 0
    for body in bullet_bodies:
        _, _, _, item_stems = _normalize_evidence_text(body)
        if item_stems & paraphrase_targets:
            matched_bullets += 1
    return matched_bullets >= min(2, len(bullet_bodies))


def _count_bullet_items(
    cleaned: str,
    noun_stem: str,
    anchor_set: set[str],
) -> int:
    """Count consecutive Markdown/Unicode bullet items grounded inside the bullet bodies."""
    lines = cleaned.splitlines()
    bullet_re = re.compile(r"^\s*(?:[-*]|\u2022)\s+(.+)$")
    best_grounded_run = 0
    current_run: list[str] = []

    def flush_run() -> None:
        nonlocal best_grounded_run
        if current_run and _bullets_are_topic_grounded(current_run, anchor_set):
            best_grounded_run = max(best_grounded_run, len(current_run))
        current_run.clear()

    for line in lines:
        bullet_match = bullet_re.match(line)
        if bullet_match:
            body = bullet_match.group(1).strip()
            kv_match = re.match(r"^([a-z][a-z0-9 _/-]{1,40}):\s+(.+)$", body)
            if kv_match and kv_match.group(1).strip() in _COLON_METADATA_LABELS:
                flush_run()
                continue
            if noun_stem == "question" and not (
                body.endswith("?") and len(re.findall(r"[a-z0-9]+", body)) >= 3
            ):
                flush_run()
                continue
            if len(_content_stems(body, exclude_framing=False)) < 2:
                flush_run()
                continue
            current_run.append(body)
        else:
            flush_run()

    flush_run()
    return best_grounded_run


def _count_identifiable_items(
    texts: list[str],
    noun_stem: str,
    anchors: list[str] | None = None,
) -> int:
    """Count distinct identifiable list items, procedural steps, or grouped questions."""
    combined_raw = "\n".join(texts)
    cleaned, _, _, _ = _normalize_evidence_text(combined_raw)
    anchor_set = set(anchors or ())

    numbered = {
        match.group(1)
        for match in re.finditer(
            r"(?:^|\n|\s|\()([1-9])\)\s+[a-z0-9]", cleaned
        )
    } | {
        match.group(1)
        for match in re.finditer(
            r"(?:^|\n)\s*([1-9])\.\s+[a-z]", cleaned
        )
    }
    bullet_count = _count_bullet_items(cleaned, noun_stem, anchor_set)

    if noun_stem == "question":
        return max(_count_adjacent_questions(cleaned), len(numbered), bullet_count)

    means_defs = [
        sent.strip()
        for sent in re.split(r"[.\n]+", cleaned)
        for m in (re.match(r"^\s*[a-z][a-z0-9 _/-]{1,40}\s+means\s+(.{6,})$", sent.strip()),)
        if m and len(m.group(1).split()) >= 2
    ]

    colon_lines = 0
    for line in cleaned.splitlines():
        line_match = re.match(r"^\s*([a-z][a-z0-9 _/-]{1,40}):\s+(.+)$", line)
        if not line_match:
            continue
        label = line_match.group(1).strip()
        value = line_match.group(2).strip()
        if label in _COLON_METADATA_LABELS:
            continue
        if len(_content_stems(value, exclude_framing=False)) >= 2:
            colon_lines += 1

    best_clause_items = 0
    list_trigger_re = re.compile(
        r"(?::|\b(?:consists?\s+of|comprises?|combines?|distinguishes?|includes?\s+the\s+following)\b)\s*([^.?\n]+)"
    )
    for match in list_trigger_re.finditer(_collapse_whitespace(cleaned)):
        body = match.group(1).strip()
        if ";" in body:
            parts = [p.strip() for p in body.split(";") if len(p.split()) >= 1]
            best_clause_items = max(best_clause_items, len(parts))
            continue
        comma_parts = [
            p.strip()
            for p in re.split(r"\s*,\s*(?:and\s+)?|\s+and\s+", body)
            if p.strip()
        ]
        if (
            len(comma_parts) >= 2
            and all(len(p.split()) <= 10 for p in comma_parts)
            and not re.match(r"^(?:relevant|applicable|important)\s+(?:to|for)\b", body)
        ):
            best_clause_items = max(best_clause_items, len(comma_parts))

    # Also allow explicit semicolon-delimited enumerations after standard verbs.
    for match in re.finditer(
        r"\b(?:includes?|are|covers?|defines?)\b\s*([^.?\n]+;[^.?\n]+)",
        _collapse_whitespace(cleaned),
    ):
        parts = [p.strip() for p in match.group(1).split(";") if len(p.split()) >= 1]
        best_clause_items = max(best_clause_items, len(parts))

    step_sentences = 0
    if noun_stem == "step":
        for sent in re.split(r"[.!?\n]+", cleaned):
            sent_clean = sent.strip()
            if not sent_clean or len(_content_stems(sent_clean)) < 2:
                continue
            words = re.findall(r"[a-z0-9_]+", sent_clean)
            starts_imperative = bool(words and words[0] in _STEP_IMPERATIVE_VERBS)
            has_seq = bool(_STEP_SEQUENCE_CUES_RE.search(sent_clean))
            if starts_imperative or has_seq:
                step_sentences += 1

    # Ensure colon_lines alone do not pass unless grounded in question topic if anchors provided.
    valid_colon_lines = 0
    if colon_lines >= 2 and (not anchor_set or bool(anchor_set & _content_stems(cleaned, exclude_framing=False))):
        valid_colon_lines = colon_lines

    return max(
        len(numbered),
        bullet_count,
        len(means_defs),
        valid_colon_lines,
        best_clause_items,
        step_sentences if step_sentences >= 3 else 0,
    )


def _satisfies_count_requirements(
    count_requirements: list[tuple[int, str]],
    texts: list[str],
    anchors: list[str] | None = None,
) -> bool:
    """Return True when identifiable item count meets each requested exact count."""
    for required_count, noun_stem in count_requirements:
        if _count_identifiable_items(texts, noun_stem, anchors=anchors) < required_count:
            return False
    return True


def _clause_matches_without_requirement(clause: _ClausePolarity, target: str) -> bool:
    """Return True only if doc clause positively permits or exempts 'without <target>'."""
    expanded_target = _CONCEPT_EXPANSIONS.get(target, set())
    mentions_target = (
        target in clause.without_targets
        or target in clause.topic_stems
        or any(exp in clause.text for exp in expanded_target)
    )
    if not mentions_target:
        return False
    if clause.has_passive_prohibition:
        return False
    if target in clause.without_targets:
        return not clause.has_negation
    return bool(
        re.search(
            r"\b(?:exempt(?:\s+from)?|optional|not\s+required|no\s+(?:[a-z]+\s+){0,2}required|does\s+not\s+require|do\s+not\s+require)\b",
            clause.text,
        )
    )


_HEADLESS_NO_CLAUSE_RE = re.compile(r"^no\b")
_CLAUSE_AUX_VERB_RE = re.compile(
    r"\b(?:is|are|was|were|be|been|being|can|cannot|could|do|does|did|may|might|must|shall|should|will|would|has|have|had)\b"
)
_RESTRICTION_DISCOVERY_STEMS = frozenset({
    "restrict", "restriction", "limit", "limitation", "prohibit", "prohibition", "boundary", "boundari",
})
_NEGATIVE_PERMISSION_STATEMENT_RE = re.compile(
    r"\b(?:has|have)\s+no\s+(?:[a-z_]+\s+){0,3}(?:access|permission|permissions|authority|ability|capability|tool|tools)\b"
    r"|\b(?:is|are)\s+not\s+(?:given|granted|authorized|permitted|allowed)\s+(?:access|permission|permissions|to\s+read|to\s+modify|to\s+update|to\s+delete)\b"
)


def _focused_action_clauses(
    qc_topic_stems: frozenset[str],
    doc_clauses: tuple[_ClausePolarity, ...],
    anchor_set: set[str],
    extra_role_stems: frozenset[str] = frozenset(),
) -> list[_ClausePolarity]:
    """Select doc clauses matching the queried action+target rather than unrelated role mentions."""
    role_stems = _ROLE_TOKEN_STEMS | extra_role_stems
    qc_actions = qc_topic_stems - role_stems - _FRAMING_TERMS
    min_topic = 1 if len(qc_topic_stems) <= 2 else 2
    candidates: list[tuple[int, int, _ClausePolarity]] = []
    for dc in doc_clauses:
        topic_overlap = len(dc.topic_stems & qc_topic_stems)
        if topic_overlap < min_topic:
            continue
        q_anchors = qc_topic_stems & anchor_set
        if q_anchors and not (dc.topic_stems & q_anchors):
            continue
        action_overlap = len((dc.topic_stems - role_stems - _FRAMING_TERMS) & qc_actions)
        if qc_actions and action_overlap == 0:
            continue
        candidates.append((action_overlap, topic_overlap, dc))
    if not candidates:
        return []
    best_action = max(item[0] for item in candidates)
    return [item[2] for item in candidates if item[0] == best_action]


def _has_polarity_conflict(
    requirements: _QuestionRequirements,
    doc_clauses: tuple[_ClausePolarity, ...],
    anchors: list[str],
) -> bool:
    """Detect negation, 'without', or 'only' polarity conflicts against question intent."""
    if not doc_clauses:
        return False

    anchor_set = set(anchors)
    requested_role_stems = frozenset(
        tok
        for kind, val in requirements.structural
        if kind == "role_phrase"
        for tok in val.split()
    )
    role_stems = _ROLE_TOKEN_STEMS | requested_role_stems

    for qc in requirements.polarity_clauses:
        min_overlap = 1 if len(qc.topic_stems) <= 2 else 2

        # 1a. Positive 'without <target>' constraint must not match 'not allowed without' / passive prohibition.
        if (
            qc.without_targets
            and not qc.has_negation
            and not qc.has_passive_prohibition
            and not requirements.is_yes_no
        ):
            for target in qc.without_targets:
                target_clauses = [
                    dc
                    for dc in doc_clauses
                    if target in dc.topic_stems
                    or any(exp in dc.text for exp in _CONCEPT_EXPANSIONS.get(target, ()))
                ]
                if target_clauses and not any(
                    _clause_matches_without_requirement(dc, target)
                    for dc in target_clauses
                ):
                    return True

        # 1b. Explicit negation or passive prohibition in question must be reflected in doc.
        if qc.has_negation or qc.has_passive_prohibition:
            qc_actions = qc.topic_stems - role_stems - _FRAMING_TERMS
            if not requirements.is_yes_no and not qc_actions:
                if not any(
                    dc.has_negation or dc.has_passive_prohibition or dc.has_only
                    for dc in doc_clauses
                ):
                    return True
            else:
                focused_dc = _focused_action_clauses(
                    qc.topic_stems,
                    doc_clauses,
                    anchor_set,
                    extra_role_stems=requested_role_stems,
                )
                if focused_dc and not any(
                    dc.has_negation or dc.has_passive_prohibition for dc in focused_dc
                ):
                    return True

        # 1c. Restrictive 'only' exclusivity checks.
        if qc.has_only:
            matching_dc = [
                dc
                for dc in doc_clauses
                if len(dc.topic_stems & qc.topic_stems) >= min_overlap
            ]
            if any(dc.affirms_broad for dc in matching_dc):
                return True
            if (
                not requirements.is_yes_no
                and matching_dc
                and not any(dc.has_only for dc in matching_dc)
            ):
                return True

    # 2. Non-Y/N affirmative question whose queried action proposition is negated/prohibited in doc.
    if not requirements.is_yes_no and not requirements.has_question_negation:
        q_prohibited = any(qc.has_passive_prohibition for qc in requirements.polarity_clauses)
        is_restriction_discovery = bool(
            anchor_set & _RESTRICTION_DISCOVERY_STEMS
        )
        is_open_capability = requirements.is_open_capability_query
        if not q_prohibited:
            for qc in requirements.polarity_clauses:
                qc_actions = qc.topic_stems - role_stems - _FRAMING_TERMS
                if (
                    is_open_capability
                    and qc_actions
                    and qc_actions <= (_OPEN_CAPABILITY_STEMS | {"action", "perform", "do"})
                ):
                    continue
                focused_dc = _focused_action_clauses(
                    qc.topic_stems,
                    doc_clauses,
                    anchor_set,
                    extra_role_stems=requested_role_stems,
                )
                if not focused_dc:
                    continue
                positive_support = [
                    dc
                    for dc in focused_dc
                    if not dc.has_negation
                    and not dc.has_passive_prohibition
                    and not dc.without_targets
                ]
                negated_match = [
                    dc
                    for dc in focused_dc
                    if (
                        (dc.has_negation or dc.has_passive_prohibition)
                        and not (
                            _HEADLESS_NO_CLAUSE_RE.match(dc.text)
                            and not _CLAUSE_AUX_VERB_RE.search(dc.text)
                        )
                        and not (
                            (is_restriction_discovery or is_open_capability)
                            and _NEGATIVE_PERMISSION_STATEMENT_RE.search(dc.text)
                        )
                    )
                ]
                if negated_match and not positive_support:
                    return True

    return False


def _evaluate_structural_alignment(
    structural: list[tuple[str, str]],
    single_line: str,
    cleaned_multiline: str,
    anchors: list[str],
    metadata: dict | None = None,
) -> tuple[set[tuple[str, str]], bool]:
    """Verify requested sections/phases/roles match without conflicting attribution."""
    structural_hits: set[tuple[str, str]] = set()
    requested_sections = {val for kind, val in structural if kind == "section"}
    requested_phases = {val for kind, val in structural if kind == "phase"}
    requested_roles = {val for kind, val in structural if kind == "role_phrase"}

    explicit_sections = set(re.findall(r"\bsection\s+(\d+)(?!\.\d)\b", single_line))
    masked_for_headings = _DECIMAL_NON_HEADING_RE.sub(" ", cleaned_multiline)
    heading_sections = {
        m.group(1) or m.group(2)
        for m in re.finditer(
            r"(?:^|\n|\.\s+)\s*(\d+)\.[1-9]\d*(?=\s+[a-z])"
            r"|\bsubsection\s+(\d+)\.[1-9]\d*\b",
            masked_for_headings,
        )
    }

    phase_single_line = _collapse_whitespace(
        _EVIDENCE_LABEL_BOILERPLATE_RE.sub(" ", single_line)
    )
    phase_cleaned_multiline = _EVIDENCE_LABEL_BOILERPLATE_RE.sub(" ", cleaned_multiline)
    phase_sentences = [
        _collapse_whitespace(s)
        for s in re.split(r"[.!?\n]+", phase_cleaned_multiline)
        if s.strip()
    ]

    doc_phases: set[str] = set()
    if re.search(r"\bphase\s+(?:i|1)\b", phase_single_line):
        doc_phases.add("1")
    if re.search(r"\bphase\s+(?:ii|2)\b", phase_single_line):
        doc_phases.add("2")
    doc_roles = {
        role
        for role in _ROLE_PHRASES
        if role in single_line or role.replace(" ", "_") in single_line
    }

    sentences = [
        _collapse_whitespace(s)
        for s in re.split(r"[.!?\n]+", cleaned_multiline)
        if s.strip()
    ]
    anchor_set = set(anchors)

    # Check Section qualifiers (reject conflicting sections or wrong-section headings).
    for value in requested_sections:
        if (
            re.search(rf"\bsection\s+{value}\b", single_line)
            or value in heading_sections
        ):
            structural_hits.add(("section", value))
        other_explicit = explicit_sections - requested_sections
        if other_explicit:
            return structural_hits, True
        other_headings = heading_sections - requested_sections
        if other_headings:
            other_role_sections = {
                _ROLE_SECTION_MAP.get(role) for role in (doc_roles - requested_roles)
            }
            if other_headings & other_role_sections:
                return structural_hits, True
            current_sec: str | None = None
            for sent in sentences:
                sent_masked = _DECIMAL_NON_HEADING_RE.sub(" ", sent)
                sec_m = re.search(
                    r"\bsection\s+(\d+)(?!\.\d)\b|^\s*(\d+)\.[1-9]\d*(?=\s+[a-z])",
                    sent_masked,
                )
                if sec_m:
                    current_sec = sec_m.group(1) or sec_m.group(2)
                if current_sec in other_headings and (
                    _content_stems(sent, exclude_framing=False) & anchor_set
                ):
                    return structural_hits, True
        elif not structural_hits and explicit_sections:
            return structural_hits, True

    _SUBCLAUSE_SPLIT_RE = re.compile(
        r",\s+(?=(?:the\s+|a\s+|an\s+|phase\s+|section\s+|soc\b|security\b|it\b|super\b))"
        r"|\b(?:while|whereas|unlike|versus|vs\.?|but|distinct\s+from|however)\b"
    )

    # Check Phase qualifiers, allowing explicit contrasts where target subclause owns anchors.
    phase_content_anchors = anchor_set - {"phase", "ii"}
    for value in requested_phases:
        target_pattern = (
            r"\bphase\s+(?:i|1)\b" if value == "1" else r"\bphase\s+(?:ii|2)\b"
        )
        if re.search(target_pattern, phase_single_line):
            structural_hits.add(("phase", value))
        other_phases = doc_phases - requested_phases
        if other_phases:
            other_pattern = (
                r"\bphase\s+(?:ii|2)\b" if other_phases == {"2"}
                else r"\bphase\s+(?:i|1)\b"
            )
            has_isolated_target_support = False
            for sent in phase_sentences:
                for sub in _SUBCLAUSE_SPLIT_RE.split(sent):
                    sub_clean = sub.strip()
                    if not sub_clean:
                        continue
                    sent_stems = _content_stems(sub_clean, exclude_framing=False)
                    has_target = bool(re.search(target_pattern, sub_clean))
                    has_other = bool(re.search(other_pattern, sub_clean))
                    matches_anchors = bool(
                        sent_stems & (phase_content_anchors or anchor_set)
                    )
                    if has_other and matches_anchors:
                        return structural_hits, True
                    if has_target and not has_other and matches_anchors:
                        has_isolated_target_support = True
            if not has_isolated_target_support:
                return structural_hits, True
        elif not structural_hits and doc_phases:
            return structural_hits, True

    # Check Role qualifiers, allowing attributed contrasts while rejecting wrong role focus.
    expected_role_sections = {
        _ROLE_SECTION_MAP[r] for r in requested_roles if r in _ROLE_SECTION_MAP
    }
    other_role_sections = set(_SECTION_ROLE_MAP.keys()) - expected_role_sections
    meta_section = (
        metadata.get("section").strip().lower()
        if isinstance(metadata, dict) and isinstance(metadata.get("section"), str)
        else None
    )
    meta_scope = metadata.get("access_scope") if isinstance(metadata, dict) else None
    meta_allowed = (
        [str(item).strip().lower() for item in metadata.get("allowed_roles", [])]
        if isinstance(metadata, dict) and isinstance(metadata.get("allowed_roles"), list)
        else []
    )
    for role in requested_roles:
        underscored = role.replace(" ", "_")
        trusted_role_metadata = (
            meta_scope == "role"
            and meta_section == underscored
            and meta_allowed == [underscored]
        )
        if role in single_line or underscored in single_line or trusted_role_metadata:
            structural_hits.add(("role_phrase", role))
        other_roles = doc_roles - requested_roles
        if (explicit_sections | heading_sections) & other_role_sections:
            if not requested_sections and not (
                (explicit_sections | heading_sections) & expected_role_sections
            ):
                return structural_hits, True
        if other_roles:
            role_target_re = re.compile(
                rf"\b(?:{re.escape(role)}|{re.escape(underscored)})\b"
            )
            other_role_re = re.compile(
                "|".join(
                    rf"\b(?:{re.escape(r)}|{re.escape(r.replace(' ', '_'))})\b"
                    for r in other_roles
                )
            )
            target_support_sents = 0
            for sent in sentences:
                for sub in _SUBCLAUSE_SPLIT_RE.split(sent):
                    sub_clean = sub.strip()
                    if not sub_clean:
                        continue
                    sent_stems = _content_stems(sub_clean, exclude_framing=False)
                    matches_anchors = bool(sent_stems & anchor_set)
                    has_req_role = bool(role_target_re.search(sub_clean))
                    has_other_role = bool(other_role_re.search(sub_clean))
                    if has_other_role and (
                        "intended audience" in sub_clean
                        or "that role only" in sub_clean
                        or (not trusted_role_metadata and matches_anchors and not has_req_role)
                    ):
                        return structural_hits, True
                    if has_req_role and not has_other_role and matches_anchors:
                        target_support_sents += 1
            if not trusted_role_metadata and target_support_sents == 0:
                return structural_hits, True

    for kind, value in structural:
        if kind == "exact_phrase":
            _, _, _, stem_set = _normalize_evidence_text(single_line)
            if value in single_line or (
                value == "four questions"
                and "four" in stem_set
                and "question" in stem_set
            ):
                structural_hits.add((kind, value))

    return structural_hits, False


def _score_document_support(
    requirements: _QuestionRequirements,
    page_content: str,
    metadata: dict | None = None,
) -> tuple[bool, set[str], set[tuple[str, str]], bool, set[str], tuple[_ClausePolarity, ...]]:
    """Evaluate a chunk's substance, structural alignment, polarity, coherence stems, and anchors."""
    cleaned, raw_tokens, stemmed_tokens, stem_set = _normalize_evidence_text(
        page_content
    )
    single_line = _collapse_whitespace(cleaned)

    doc_content_stems = {
        stemmed
        for raw_token, stemmed in zip(raw_tokens, stemmed_tokens)
        if raw_token not in _STOPWORDS
        and stemmed not in _STOPWORDS
        and len(stemmed) > 1
    }
    coherence_stems = {
        stemmed
        for raw_token, stemmed in zip(raw_tokens, stemmed_tokens)
        if raw_token not in _STOPWORDS
        and stemmed not in _STOPWORDS
        and raw_token not in _FRAMING_TERMS
        and stemmed not in _FRAMING_TERMS
        and raw_token not in _COHERENCE_GENERIC_TERMS
        and stemmed not in _COHERENCE_GENERIC_TERMS
        and stemmed not in _META_STUB_WORDS
        and len(stemmed) > 1
    }
    meaningful_novel = {
        stemmed
        for stemmed in (doc_content_stems - requirements.stems)
        if stemmed not in _META_STUB_WORDS
    }
    has_substance = len(meaningful_novel) >= 1 and len(doc_content_stems) >= 3

    matched_anchors: set[str] = {
        anchor
        for anchor in requirements.anchors
        if _anchor_matches_text(anchor, single_line, stem_set)
    }

    structural_hits, has_structural_conflict = _evaluate_structural_alignment(
        requirements.structural,
        single_line,
        cleaned,
        requirements.anchors,
        metadata=metadata,
    )
    doc_clauses = _extract_clause_polarities(page_content)
    if has_structural_conflict:
        return (
            has_substance,
            matched_anchors,
            structural_hits,
            True,
            coherence_stems,
            doc_clauses,
        )

    if _has_polarity_conflict(requirements, doc_clauses, requirements.anchors):
        return (
            has_substance,
            matched_anchors,
            structural_hits,
            True,
            coherence_stems,
            doc_clauses,
        )

    for left_stems, right_stems in requirements.comparison_pairs:
        if not _chunk_supports_comparison_pair(page_content, left_stems, right_stems):
            return (
                has_substance,
                matched_anchors,
                structural_hits,
                True,
                coherence_stems,
                doc_clauses,
            )

    return (
        has_substance,
        matched_anchors,
        structural_hits,
        False,
        coherence_stems,
        doc_clauses,
    )


def _valid_distance(metadata: object, max_distance: float) -> float | None:
    """Return finite similarity_distance within max_distance, or None."""
    if not isinstance(metadata, dict):
        return None
    distance = metadata.get("similarity_distance")
    if (
        isinstance(distance, bool)
        or not isinstance(distance, Real)
        or not math.isfinite(float(distance))
    ):
        return None
    numeric_distance = float(distance)
    if numeric_distance < 0.0 or numeric_distance > max_distance:
        return None
    return numeric_distance


def _filter_relevant_documents(documents):
    """Keep only results with a verified, sufficiently close vector match."""

    max_distance = float(settings.RETRIEVER_MAX_DISTANCE)
    if not math.isfinite(max_distance) or max_distance < 0.0:
        return []

    relevant = []
    for document in documents:
        metadata = getattr(document, "metadata", None)
        if _valid_distance(metadata, max_distance) is not None:
            relevant.append(document)
    return relevant


def _chunks_are_topically_coherent(
    primary_item: tuple[
        object, int, float, float, set[str], set[tuple[str, str]], set[str], tuple[_ClausePolarity, ...]
    ],
    candidate_item: tuple[
        object, int, float, float, set[str], set[tuple[str, str]], set[str], tuple[_ClausePolarity, ...]
    ],
) -> bool:
    """Require meaningful shared subject/action overlap without framing-word shortcuts."""
    shared_anchors = (
        (primary_item[4] & candidate_item[4])
        - _FRAMING_TERMS
        - _META_STUB_WORDS
        - _COHERENCE_GENERIC_TERMS
    )
    if shared_anchors:
        return True
    shared_substantive = primary_item[6] & candidate_item[6]
    return len(shared_substantive) >= 1


_TRUNCATION_REFUTATION_RE = re.compile(
    r"\b(?:false|untrue|incorrect|not\s+the\s+case)\s+that\b"
)


def _chunks_contradict(
    selected_clauses: list[tuple[_ClausePolarity, ...]],
    candidate_clauses: tuple[_ClausePolarity, ...],
    non_role_anchors: frozenset[str] = frozenset(),
) -> bool:
    """Detect direct polarity contradictions on matching question-relevant action+target clauses."""
    for prev_clauses in selected_clauses:
        for pc in prev_clauses:
            pc_actions = pc.topic_stems - _ROLE_TOKEN_STEMS - _FRAMING_TERMS - _COHERENCE_GENERIC_TERMS
            if len(pc_actions) < 2:
                continue
            for cc in candidate_clauses:
                cc_actions = cc.topic_stems - _ROLE_TOKEN_STEMS - _FRAMING_TERMS - _COHERENCE_GENERIC_TERMS
                if len(cc_actions) < 2:
                    continue
                shared_actions = pc_actions & cc_actions
                max_len = max(len(pc_actions), len(cc_actions))
                if len(shared_actions) < 2 or (len(shared_actions) / max_len) < 0.65:
                    continue
                if non_role_anchors and not (shared_actions & non_role_anchors):
                    continue
                if pc.text in cc.text or cc.text in pc.text:
                    longer_text = pc.text if len(pc.text) >= len(cc.text) else cc.text
                    if not _TRUNCATION_REFUTATION_RE.search(longer_text):
                        continue
                pc_roles = pc.topic_stems & _ROLE_TOKEN_STEMS
                cc_roles = cc.topic_stems & _ROLE_TOKEN_STEMS
                if pc_roles and cc_roles and pc_roles != cc_roles:
                    continue
                if pc.without_targets == cc.without_targets and pc.has_negation != cc.has_negation:
                    return True
    return False


def _select_sufficient_evidence(question, documents, user_role: str | None = None):
    """Select authorized chunks whose content substantively supports the question.

    Cosine distance remains a bounded retrieval and ranking signal, separate
    from content-aware evidence validation. Chunks are evaluated using
    morphological normalization, domain concept expansions, factual substance
    checks (rejecting question-echo stubs), comparison and exact-count checks,
    polarity/negation alignment, structural qualifiers, and coherent multi-chunk
    complementary coverage.
    """

    if not isinstance(question, str) or not question.strip():
        return []

    max_distance = float(settings.RETRIEVER_MAX_DISTANCE)
    if not math.isfinite(max_distance) or max_distance < 0.0:
        return []

    requirements = _extract_question_requirements(question, user_role=user_role)
    anchors = requirements.anchors
    if not anchors:
        return []

    scored_candidates = []
    for index, document in enumerate(documents):
        content = getattr(document, "page_content", None)
        metadata = getattr(document, "metadata", None)
        distance = _valid_distance(metadata, max_distance)
        if (
            not isinstance(content, str)
            or not content.strip()
            or distance is None
        ):
            continue

        (
            has_substance,
            matched_anchors,
            structural_hits,
            has_conflict,
            coherence_stems,
            doc_clauses,
        ) = _score_document_support(requirements, content, metadata=metadata)
        if not has_substance or has_conflict or not matched_anchors:
            continue

        coverage = len(matched_anchors) / len(anchors)
        scored_candidates.append((
            document,
            index,
            distance,
            coverage,
            matched_anchors,
            structural_hits,
            coherence_stems,
            doc_clauses,
        ))

    if not scored_candidates:
        return []

    # Rank by anchor coverage, structural hits, then retrieval similarity distance.
    scored_candidates.sort(
        key=lambda item: (-item[3], -len(item[5]), item[2], item[1])
    )
    primary = scored_candidates[0]
    best_coverage = primary[3]
    if best_coverage < _MIN_BEST_SINGLE_CHUNK_COVERAGE:
        return []
    if len(anchors) >= 3 and len(primary[4]) < 2:
        return []

    selected = []
    selected_texts: list[str] = []
    selected_clauses: list[tuple[_ClausePolarity, ...]] = []
    covered_anchors: set[str] = set()
    covered_structural: set[tuple[str, str]] = set()
    required_structural = set(requirements.structural)
    non_role_anchors = frozenset(set(anchors) - _ROLE_TOKEN_STEMS)
    max_context_chunks = max(1, int(settings.MAX_CONTEXT_CHUNKS))
    has_contradiction = False

    for candidate in scored_candidates:
        (
            document,
            _index,
            _distance,
            coverage,
            matched_anchors,
            structural_hits,
            _coherence_stems,
            doc_clauses,
        ) = candidate
        new_anchors = matched_anchors - covered_anchors
        new_structural = structural_hits - covered_structural

        if selected:
            if _chunks_contradict(
                selected_clauses,
                doc_clauses,
                non_role_anchors=non_role_anchors,
            ):
                if (
                    requirements.is_yes_no
                    or len(matched_anchors) >= max(2, math.ceil(len(primary[4]) * 0.5))
                ):
                    has_contradiction = True
                continue

            structural_already_met = not (required_structural - covered_structural)
            comparison_met = (
                not requirements.comparison_pairs
                or _has_comparison_support(requirements.comparison_pairs, selected_texts)
            )
            count_met = (
                not requirements.count_requirements
                or _satisfies_count_requirements(
                    requirements.count_requirements, selected_texts, anchors=anchors
                )
            )
            coverage_met = (len(covered_anchors) / len(anchors)) >= _MIN_COMBINED_ANCHOR_COVERAGE
            needs_more_evidence = not (
                coverage_met and structural_already_met and comparison_met and count_met
            )

            if len(selected) >= max_context_chunks and not needs_more_evidence:
                break

            if (
                best_coverage >= _STRONG_ANCHOR_COVERAGE
                and not needs_more_evidence
                and coverage < _INDIVIDUALLY_SUFFICIENT_COVERAGE
            ):
                continue

            if not _chunks_are_topically_coherent(primary, candidate):
                continue

            if len(anchors) >= 3 and len(matched_anchors) < 2:
                adds_needed_comparison = (
                    not comparison_met
                    and _has_comparison_support(
                        requirements.comparison_pairs,
                        selected_texts + [document.page_content],
                    )
                )
                adds_needed_count = False
                if not count_met:
                    before_count = sum(
                        _count_identifiable_items(selected_texts, noun, anchors=anchors)
                        for _, noun in requirements.count_requirements
                    )
                    after_count = sum(
                        _count_identifiable_items(
                            selected_texts + [document.page_content],
                            noun,
                            anchors=anchors,
                        )
                        for _, noun in requirements.count_requirements
                    )
                    adds_needed_count = after_count > before_count

                if not (bool(new_structural) or adds_needed_comparison or adds_needed_count):
                    continue

            if (
                not new_anchors
                and not new_structural
                and coverage < _INDIVIDUALLY_SUFFICIENT_COVERAGE
                and comparison_met
                and count_met
            ):
                continue

        selected.append(document)
        selected_texts.append(document.page_content)
        selected_clauses.append(doc_clauses)
        covered_anchors |= matched_anchors
        covered_structural |= structural_hits

    if has_contradiction:
        return []

    combined_coverage = len(covered_anchors) / len(anchors)
    if combined_coverage < _MIN_COMBINED_ANCHOR_COVERAGE:
        return []

    if required_structural - covered_structural:
        return []

    if (
        requirements.comparison_pairs
        and not _has_comparison_support(requirements.comparison_pairs, selected_texts)
    ):
        return []

    if (
        requirements.count_requirements
        and not _satisfies_count_requirements(
            requirements.count_requirements, selected_texts, anchors=anchors
        )
    ):
        return []

    return selected[:max_context_chunks]


def _extract_lexical_rescue_terms(
    question: str,
    user_role: str | None = None,
) -> list[str]:
    """Extract sanitized lexical rescue phrases/anchors for authorized fallback search."""
    cleaned, _, _, _ = _normalize_evidence_text(question)
    single_line = _collapse_whitespace(cleaned)
    anchor_line = _strip_anchor_navigation_phrases(single_line)
    _, raw_tokens, stemmed_tokens, _ = _normalize_evidence_text(anchor_line)
    terms: list[str] = []
    if re.search(r"\bfour\s+questions?\b", single_line):
        terms.append("four questions")
    if "data flow" in single_line:
        terms.append("data flow")

    for raw_token, stemmed in zip(raw_tokens, stemmed_tokens):
        if (
            raw_token in _STOPWORDS
            or stemmed in _STOPWORDS
            or raw_token in _FRAMING_TERMS
            or stemmed in _FRAMING_TERMS
            or stemmed in _ROLE_TOKEN_STEMS
            or len(raw_token) < 3
        ):
            continue
        if raw_token not in terms:
            terms.append(raw_token)
        for expansion_key in (raw_token, stemmed):
            for expanded in sorted(_CONCEPT_EXPANSIONS.get(expansion_key, ())):
                if expanded not in terms:
                    terms.append(expanded)
                if len(terms) >= 6:
                    break
            if len(terms) >= 6:
                break
        if len(terms) >= 6:
            break

    if (
        not terms
        and user_role is not None
        and _OPEN_CAPABILITY_PREFIX_RE.match(single_line)
        and re.search(r"\b(?:can|may)\b", single_line)
    ):
        resolved_role = normalize_role(user_role)
        if resolved_role is not None:
            terms.append(resolved_role.replace("_", " "))
    return terms[:6]


_ELIGIBLE_LLM_FALLBACK_STATUS_CODES = frozenset({401, 403, 404, 408, 429})
_ELIGIBLE_GROQ_ERROR_NAMES = frozenset({
    "APIConnectionError",
    "APITimeoutError",
    "AuthenticationError",
    "InternalServerError",
    "NotFoundError",
    "PermissionDeniedError",
    "RateLimitError",
})
_ELIGIBLE_HTTPX_ERROR_NAMES = frozenset({
    "ConnectError",
    "ConnectTimeout",
    "PoolTimeout",
    "ReadTimeout",
    "RemoteProtocolError",
    "TimeoutException",
    "TransportError",
    "WriteTimeout",
})


class GeminiBackupLLM:
    """Google GenAI backup LLM wrapper reusing the existing GEMINI_API_KEY."""

    def __init__(
        self,
        api_key: str | None = None,
        model_name: str | None = None,
        temperature: float | None = None,
        timeout_ms: int = 12_000,
    ) -> None:
        resolved_key = (
            api_key
            if api_key is not None
            else (settings.GEMINI_API_KEY or os.environ.get("GEMINI_API_KEY", ""))
        )
        if not isinstance(resolved_key, str) or not resolved_key.strip():
            raise RuntimeError("GEMINI_API_KEY is not configured for backup LLM.")
        self._api_key = resolved_key.strip()
        self.model_name = (model_name or settings.GEMINI_LLM_MODEL).strip()
        self.temperature = (
            settings.LLM_TEMPERATURE if temperature is None else float(temperature)
        )
        self.timeout_ms = timeout_ms
        self._client = None

    def _get_client(self):
        if self._client is None:
            from google import genai
            from google.genai import types

            self._client = genai.Client(
                api_key=self._api_key,
                http_options=types.HttpOptions(timeout=self.timeout_ms),
            )
        return self._client

    def invoke(self, messages):
        """Invoke Gemini generative model using the same system and human prompt messages."""
        from google.genai import types

        system_parts: list[str] = []
        user_parts: list[str] = []
        for message in messages:
            content = getattr(message, "content", None)
            if not isinstance(content, str) or not content.strip():
                continue
            msg_type = str(getattr(message, "type", "")).lower()
            if msg_type == "system":
                system_parts.append(content.strip())
            else:
                user_parts.append(content.strip())

        if not user_parts:
            raise ValueError("A non-empty prompt is required for Gemini backup.")

        config_kwargs: dict[str, object] = {"temperature": self.temperature}
        if system_parts:
            config_kwargs["system_instruction"] = "\n\n".join(system_parts)

        client = self._get_client()
        response = client.models.generate_content(
            model=self.model_name,
            contents="\n\n".join(user_parts),
            config=types.GenerateContentConfig(**config_kwargs),
        )
        text = getattr(response, "text", None)
        if not isinstance(text, str) or not text.strip():
            raise RuntimeError("Gemini backup LLM returned an empty response.")
        return type("_GeminiResponse", (), {"content": text})()


def get_backup_llm():
    """Initialize the Gemini backup language model."""
    return GeminiBackupLLM(
        model_name=settings.GEMINI_LLM_MODEL,
        temperature=settings.LLM_TEMPERATURE,
    )


def _is_eligible_llm_fallback_error(error: BaseException, *, stage: str) -> bool:
    """Return True only for eligible Groq provider/transient/config errors."""
    if settings.LLM_PROVIDER != "groq" or not settings.GEMINI_LLM_BACKUP_ENABLED:
        return False

    ctx = extract_safe_error_context(error, default_stage=stage)
    status_code = ctx.get("status_code")
    if isinstance(status_code, int) and (
        status_code in _ELIGIBLE_LLM_FALLBACK_STATUS_CODES
        or 500 <= status_code < 600
    ):
        return True

    if stage == "llm_init" and isinstance(error, RuntimeError):
        return True

    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, (TimeoutError, ConnectionError, OSError)):
            return True
        cls_name = type(current).__name__
        mod_name = type(current).__module__
        if mod_name.startswith("groq") and cls_name in _ELIGIBLE_GROQ_ERROR_NAMES:
            return True
        if mod_name.startswith("httpx") and cls_name in _ELIGIBLE_HTTPX_ERROR_NAMES:
            return True
        current = (
            current.__cause__
            if current.__cause__ is not None
            else current.__context__
        )

    return False


def get_llm():
    """Initialize the configured language model."""

    if settings.LLM_PROVIDER == "groq":
        if not settings.GROQ_API_KEY:
            raise RuntimeError("Groq API key is not configured.")

        return ChatGroq(
            model=settings.GROQ_MODEL,
            api_key=settings.GROQ_API_KEY,
            temperature=settings.LLM_TEMPERATURE,
            timeout=10.0,
            max_retries=0,
        )

    if settings.LLM_PROVIDER == "xai":
        if not settings.XAI_API_KEY:
            raise RuntimeError("xAI API key is not configured.")

        return ChatOpenAI(
            model=settings.XAI_MODEL,
            api_key=settings.XAI_API_KEY,
            base_url="https://api.x.ai/v1",
            temperature=settings.LLM_TEMPERATURE,
        )

    raise RuntimeError("Unsupported LLM provider.")


def _build_sources(documents):
    """Build unique source/page references from retrieved documents."""

    sources = []
    seen_sources = set()

    for document in documents:
        metadata = getattr(document, "metadata", None)

        if not isinstance(metadata, dict):
            raise RuntimeError("Retrieved document metadata is invalid.")

        source = metadata.get("source", "Unknown source")
        page = metadata.get(
            "page_number",
            metadata.get("page", "Unknown"),
        )

        if not isinstance(source, (str, int)):
            source = "Unknown source"

        if not isinstance(page, (str, int)):
            page = "Unknown"

        source_key = (source, page)

        if source_key not in seen_sources:
            seen_sources.add(source_key)
            sources.append({
                "source": source,
                "page": page,
            })

    return sources


def answer_question(
    question: str,
    user_role: str,
    account_status: str,
) -> dict:
    """Retrieve authorized context and generate a grounded answer."""

    role = authorize_user(user_role, account_status)

    if not isinstance(question, str) or not question.strip():
        raise ValueError("A valid question is required.")

    stage = "reader_config"
    try:
        # The authenticated server-side role selects the reader account.
        # The client cannot choose or override this connection.
        reader_connection = settings.get_reader_connection(role)

        stage = "vector_store_init"
        vector_store = SupabaseVectorStore(
            conninfo=reader_connection
        )

        stage = "retrieval"
        documents = retrieve_documents(
            vector_store=vector_store,
            question=question.strip(),
            user_role=role,
        )

        # Defense in depth: authorize again before prompt construction.
        stage = "evidence_filter"
        documents = filter_authorized_documents(
            documents,
            role,
        )
        # Defense in depth: only scored, sufficiently relevant evidence may
        # reach prompt construction, even if a custom store returns extras.
        documents = _filter_relevant_documents(documents)
        supports_role_arg = (
            "user_role" in inspect.signature(_select_sufficient_evidence).parameters
        )
        documents = (
            _select_sufficient_evidence(question, documents, user_role=role)
            if supports_role_arg
            else _select_sufficient_evidence(question, documents)
        )

        if not documents and hasattr(vector_store, "lexical_search"):
            rescue_terms = _extract_lexical_rescue_terms(question, user_role=role)
            if rescue_terms:
                rescue_documents = vector_store.lexical_search(
                    query=question.strip(),
                    terms=rescue_terms,
                    user_role=role,
                    k=min(settings.RETRIEVER_K, 6),
                )
                rescue_documents = filter_authorized_documents(
                    rescue_documents,
                    role,
                )
                rescue_documents = _filter_relevant_documents(rescue_documents)
                documents = (
                    _select_sufficient_evidence(
                        question,
                        rescue_documents,
                        user_role=role,
                    )
                    if supports_role_arg
                    else _select_sufficient_evidence(question, rescue_documents)
                )

        if not documents:
            return {
                "answer": (
                    "I could not find an answer in the authorized "
                    "KRYPTRION reference documents."
                ),
                "sources": [],
                "retrieved_chunks": 0,
            }

        stage = "prompt_build"
        messages = build_rag_prompt(
            question=question,
            documents=documents,
            user_role=role,
        )

        provider_used = settings.LLM_PROVIDER
        try:
            stage = "llm_init"
            llm = get_llm()
            stage = "llm_invoke"
            response = llm.invoke(messages)
            stage = "llm_response"
            answer = getattr(response, "content", None)

            if not isinstance(answer, str) or not answer.strip():
                raise RuntimeError("The language model returned an invalid response.")
        except Exception as primary_error:
            gemini_key = settings.GEMINI_API_KEY or os.environ.get("GEMINI_API_KEY", "")
            has_gemini_key = isinstance(gemini_key, str) and bool(gemini_key.strip())
            if not (
                has_gemini_key
                and _is_eligible_llm_fallback_error(primary_error, stage=stage)
            ):
                raise

            logger.warning(
                "Primary LLM failed; attempting backup provider (%s)",
                format_safe_llm_event(
                    provider="groq",
                    model=settings.GROQ_MODEL,
                    mode="primary",
                    status="failure",
                    error=primary_error,
                    default_stage=stage,
                ),
            )
            try:
                stage = "llm_backup_init"
                backup_llm = get_backup_llm()
                stage = "llm_backup_invoke"
                response = backup_llm.invoke(messages)
                stage = "llm_backup_response"
                answer = getattr(response, "content", None)

                if not isinstance(answer, str) or not answer.strip():
                    raise RuntimeError(
                        "The backup language model returned an invalid response."
                    )
                provider_used = "gemini"
            except Exception as backup_error:
                logger.error(
                    "Backup LLM failed (%s)",
                    format_safe_llm_event(
                        provider="gemini",
                        model=settings.GEMINI_LLM_MODEL,
                        mode="fallback",
                        status="failure",
                        error=backup_error,
                        default_stage="llm_backup_invoke",
                    ),
                )
                raise PipelineStageError(
                    "Both primary and backup language models failed.",
                    stage="llm_backup_invoke",
                ) from backup_error

        if provider_used == "gemini":
            logger.info(
                "RAG answer generated (%s)",
                format_safe_llm_event(
                    provider="gemini",
                    model=settings.GEMINI_LLM_MODEL,
                    mode="fallback",
                    status="success",
                ),
            )
        elif provider_used == "groq":
            logger.info(
                "RAG answer generated (%s)",
                format_safe_llm_event(
                    provider="groq",
                    model=settings.GROQ_MODEL,
                    mode="primary",
                    status="success",
                ),
            )

        sources = _build_sources(documents)

        return {
            "answer": answer.strip(),
            "sources": sources,
            "retrieved_chunks": len(documents),
        }

    except (PermissionError, ValueError):
        raise

    except Exception as error:
        ctx = extract_safe_error_context(error, default_stage=stage)
        logger.error(
            "KRYPTRION RAG pipeline failed (%s)",
            format_safe_error_fields(error, default_stage=stage),
        )

        raise PipelineStageError(
            "The RAG pipeline could not complete the request.",
            stage=str(ctx["stage"]),
        ) from error
