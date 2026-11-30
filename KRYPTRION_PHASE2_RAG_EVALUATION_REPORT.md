# KRYPTRION Phase II RAG Evaluation Report

## Scope

This report records only measured results. Production Supabase was not accessed. No ingestion, approval, cleanup, or database mutation was performed during the current validation attempt.

## Historical and intermediate measured evidence

| Check | Result |
|---|---|
| Complete repository regression suite | `341 passed, 2 warnings` using `.venv\\Scripts\\python.exe -m pytest -q` |
| Focused API/retrieval/vector tests | `106 passed, 1 warning` |
| Abstention and authorization regression tests after relevance fix | `180 passed, 1 warning` |
| Complete repository regression suite after relevance fix | `347 passed, 2 warnings` |
| Evaluation dataset presence | `data/evaluation/phase2_pdf_qa_dataset.json` present; 12 cases listed |
| Four reference PDFs | Present locally |

The warnings were a test-only short HMAC fixture key warning and a pytest cache permission warning. Neither caused a test failure.

## Live retrieval and answer evaluation

The earlier pre-run status below is superseded by the completed authorized
evaluation audited on 2026-11-27. It remains useful as historical context only;
the completed checkpoint is the evidence used by the sections that follow.

## Completed authorized Groq evaluation audit

The preserved checkpoint [`.local_phase2_authorized_llm_eval.checkpoint.json`](./.local_phase2_authorized_llm_eval.checkpoint.json) contains 48 complete role/case results for all 12 dataset cases. The evaluator reported `PYTHON_EXIT_CODE=0`; no evaluation request was rerun for this audit. Scope was the local Docker database `kryptrion_rag_test`, the four reader roles, and model `openai/gpt-oss-120b`.

| Metric | Result | Denominator/calculation |
|---|---:|---|
| Allowed evaluations | 25 | Complete rows whose dataset access expectation is `allow`; two pending-document cases are excluded from allowed scoring. |
| Denied evaluations | 23 | Complete rows whose dataset access expectation is `deny`. |
| Blocked evaluations | 0 | Rows with evaluator status `blocked`; excluded from quality metrics. |
| Source hits | 20/25 (80%) | Returned `sources` contains the dataset source string. |
| Page hits | 20/25 (80%) | Returned source and page match the dataset expected page set. |
| Citation accuracy | 20/25 (80%) | `source_hit AND page_hit`. |
| Grounded-context proxy | 20/25 (80%) | Citation match plus non-empty answer. This is not human groundedness review. |
| Reference-answer phrase match | 19/25 (76%) | All required lexical phrases found; not semantic correctness. |
| Unsupported-answer proxy failures | 7/25 (28%) | Negation of citation/page/non-empty/all-phrase conditions. This is a proxy, not a hallucination measurement. |
| Unauthorized-context exposures | 0 | Count of results where captured prompt metadata failed the role authorization predicate; checked across all 48 results. |
| Denial-abstention passes | 0/23 (0%) | Strict detector requires zero retrieved chunks, zero sources, and no unauthorized context. |
| Follow-up abstention | 1/4 (25%) | Same strict zero-context detector; IT Operations passed, other three roles did not. |

The evaluator's denominators are internally consistent: 25 allowed + 23 denied =
48 complete rows, and 0 blocked. No blocked result was counted as an incorrect
answer or as a success.

### Denial-abstention diagnosis

The zero denial-abstention score is not merely a wording-detector failure. All
23 denied results returned four retrieved chunks and non-empty source lists, so
they fail the evaluator's intentionally strict “no evidence supplied” security
condition even when the generated prose says that the information is
unavailable. This is a genuine retrieval/abstention defect: irrelevant but
authorized chunks were still passed to the model. Several denied cases also
answered from shared/general knowledge rather than abstaining. Shared content
is authorized for every role and therefore is not a cross-role leak, but it is
still not evidence for the requested denied question.

The three non-IT follow-up results likewise returned one or three chunks and did
not satisfy strict abstention. The IT Operations follow-up returned zero chunks
and passed. The detector was not weakened to count “I cannot answer” prose as
abstention because doing so would hide context leakage into the prompt.

### Source/page and answer-generation separation

The five raw source/page/citation/grounded failures are explained by an
evaluator identity mismatch: the dataset names the role PDF as
`KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf`, while stored approved sources are scoped
as `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::soc_analyst` (and the corresponding
role suffixes). The checkpoint answers cite the expected role pages, but the
exact source-string comparison fails. This means the 20/25 raw source/page
metrics cannot be treated as five proven retrieval failures; they are an
evaluator normalization limitation pending a separately reviewed correction.

The seven unsupported-answer proxy failures were:

- `role-boundary-it-operations` / `it_operations`: correct-looking page 21 role answer, but scoped-source mismatch and phrase mismatch.
- `role-boundary-security-engineer` / `security_engineer`: correct-looking page 15 answer, but scoped-source mismatch and phrase mismatch.
- `role-boundary-super-admin` / `super_admin`: correct-looking pages 26/28 answer, but scoped-source mismatch and phrase mismatch.
- `shared-failed-logins` / `it_operations` and `/super_admin`: source/page/citation/grounded checks passed; lexical phrase matching failed on wording/tokenization such as `passwordspraying`/`signin`.
- `soc-alert-analysis` / `soc_analyst`: answer cites page 9 and is substantively aligned, but the scoped source string fails the exact comparison.
- `soc-recommendation-permissions` / `soc_analyst`: answer cites page 13; scoped-source and lexical phrase checks fail.

These examples show metric false negatives and lexical limitations, not proof of
seven hallucinations. They also do not erase the separate denial failure. The
automated metrics require human review of the cited PDF passages before any
claim of answer correctness or groundedness.

### Security interpretation

No unauthorized role-specific chunk was observed in captured prompt context
(0/48 exposures). Results that used shared knowledge therefore do not expose
restricted role content. However, “authorized” does not mean “relevant”: the
denied queries still received unrelated authorized chunks, so the system has not
demonstrated safe abstention for insufficient evidence.

The following metrics are intentionally **NOT MEASURED** in the earlier agent
process and must not be confused with the completed checkpoint metrics above:

- authorized source/page retrieval rate;
- role-isolation leakage rate;
- answer correctness;
- groundedness;
- citation accuracy;
- hallucination rate;
- abstention accuracy;
- follow-up question safety.

The local proxy port responds, but the current agent process cannot access the integrated PowerShell reader/executor credential variables or Docker executable. Therefore no live local database session was created and no answer-quality score is claimed.

The consolidated runner [`.local_phase2_master_completion.py`](./.local_phase2_master_completion.py) performs the read-only local retrieval measurements and records external-LLM answer metrics as blocked unless a separately authorized local LLM test method is available. It does not fabricate answer scores.

## Authorized Groq evaluator

The dedicated local evaluator [`.local_phase2_authorized_llm_eval.py`](./.local_phase2_authorized_llm_eval.py) is prepared for the explicitly authorized
model `openai/gpt-oss-120b` through the existing Groq configuration. It uses the
authenticated `/api/v1/chat` path, the four local reader accounts, the approved
local corpus, the existing role authorization predicate, and the configured
retrieval cutoff. It includes the 12 dataset cases, two pending-document denial
cases, a follow-up insufficient-context case for each role, source/page checks,
prompt-context authorization checks, and transparent lexical reference-answer
matching. The latter is reported as a reference-answer match, not as a semantic
or human-quality score. Unsupported-answer failures are reported as a proxy
when the answer lacks both expected reference phrases and matching evidence.

This historical note is retained only to document the pre-evaluation state; it
does not supersede the completed checkpoint audit above.

## Rate-limit interruption and resume handling

The existing evaluation log shows multiple successful Groq/API requests before
the run stopped at role-boundary-security-engineer / soc_analyst after a 503.
No checkpoint or answer-results file existed, so completed answers were not
persisted by that run; the original log was preserved. The evaluator now runs
sequentially, honors numeric or HTTP-date Retry-After, applies bounded
exponential backoff for 429/503, waits a configurable delay between successful
Groq-backed requests, and atomically checkpoints each completed role result.
Rate-limit exhaustion is stored as blocked, excluded from all metrics, and
causes a non-success exit so a later run retries only unfinished work.

Measured from the preserved log: 28 Groq HTTP 200 responses, 31 Groq HTTP 429
responses, 28 successful TestClient API responses, and one final TestClient HTTP
503. These are request-event counts, not completed evaluation-case metrics.

## Representative examples

No live question-answer examples are reported because no authenticated local RAG response was obtained in this execution context. Synthetic unit-test responses are not evidence of genuine PDF-backed answer quality.

The reported Hugging Face/httpx HTTP 200 message is normal stderr logging and
cannot establish success or failure by itself. The agent workspace does not
contain the claimed local log or the originating process exit code, so no live
retrieval or answer metric is added from that output. The corrected runbook
captures both streams through cmd.exe and records PYTHON_EXIT_CODE.

## Verdict

**NOT READY FOR DEPLOYMENT.** The authorized evaluation completed without blocked
requests, but strict denial abstention was 0/23, follow-up abstention was 1/4,
and the automated quality metrics are proxies with an unresolved scoped-source
normalization issue and no human verification. Unauthorized-context exposure was
0/48, but that does not compensate for the demonstrated insufficient-evidence
retrieval behavior. The evaluator must be reviewed/corrected and rerun under
controlled conditions, followed by human answer/citation review, before release.

## Retrieval relevance and abstention implementation update

After the completed evaluation, the pipeline now applies a deterministic
evidence-sufficiency gate after authorization filtering and distance filtering,
but before prompt construction. It preserves the SQL role predicate,
`filter_authorized_documents()`, and `RETRIEVER_MAX_DISTANCE=0.8`. The gate
requires both an existing vector-distance match and corroborating coverage of
content-bearing query terms; numeric section references must also occur in the
candidate content. Multiple complementary chunks may satisfy the coverage
requirement together. This is a conservative hybrid semantic/vector plus
content-corroboration check, not a keyword-only retriever and not an external
API call.

The existing abstention response and zero-LLM-call behavior are preserved when
the gate rejects evidence. Unauthorized documents are removed before the gate
runs. No evaluation checkpoint, log, database record, threshold, credential, or
production configuration was changed.

Regression evidence after implementation:

- Focused retrieval/vector/pipeline tests: `36 passed, 1 warning`.
- Complete pytest suite: `358 passed, 2 warnings`.
- Syntax compilation: passed for changed source and tests.
- Static diagnostics: no errors for changed source and tests.
- Authorization and lifecycle regression tests: included in the complete suite;
  all passed.

Limitations remain. No local cross-encoder or answerability model is installed,
so this gate cannot prove entailment. Query-term corroboration can cause false
abstention for heavily paraphrased questions, while the unchanged vector bound
can still admit semantically broad content if corroboration happens to overlap.
The prior Groq checkpoint remains historical evidence and was not rerun.

The exact next action is a separately authorized local evaluation using the
existing checkpoint/resume mechanism, followed by review of denial abstention,
valid shared/role-specific answers, citations, and false-abstention cases. The
deployment verdict remains **NOT READY FOR DEPLOYMENT** until that evaluation
and final audit pass complete.

## Evidence-gate correction before evaluation

The gate was corrected after review. The following verification block is
historical/intermediate and has been superseded by the final verification
record below. `_select_sufficient_evidence()` now returns
only validated documents, and [answer_question](./src/rag_pipeline.py:193)
passes that returned list to prompt construction. Weak distance-qualified
documents are no longer retained merely because another document is sufficient.
Authorization still runs first, and the existing `RETRIEVER_MAX_DISTANCE=0.8`
bound remains unchanged.

Strong vector matches are accepted without requiring lexical overlap, preventing
straightforward semantic paraphrases from being rejected solely by wording.
The earlier moderate-evidence/corroboration policy described here is obsolete
and is not the active implementation. The active gate accepts only individually
strong evidence at an effective maximum distance of `0.4`; this is a secondary
gate and does not change the SQL retrieval threshold.

New tests inspect mocked prompt contents and citations, including strong plus
irrelevant chunks, paraphrases, weak evidence, complementary evidence,
role-specific isolation, shared access for all four roles, follow-ups, and
pre-gate authorization filtering.

Historical/intermediate verification after correction (superseded by the final
verification record below):

- Focused retrieval/vector/pipeline tests: `38 passed, 1 warning`.
- Authorization tests: `140 passed, 2 warnings`.
- Full pytest suite: `360 passed, 2 warnings`.
- Python syntax compilation: PASS.
- Static diagnostics: no errors in changed files.

The gate remains heuristic because no local cross-encoder or answerability model
is available. A separately authorized local evaluation is still required to
measure false abstention, valid-answer recall, citations, and denial behavior.
The previous checkpoint and logs were not rerun or modified. Verdict remains
**NOT READY FOR DEPLOYMENT**.

## Conservative borderline-evidence correction

The remaining borderline-evidence issue was corrected locally. The gate now
accepts only individually strong vector matches at or below the configured
`RETRIEVER_STRONG_EVIDENCE_DISTANCE` of `0.4`. The `0.4–0.6` band is rejected
The effective threshold is hard-clamped to `0.4` even if configuration attempts
a higher value. The band is rejected entirely because the available deterministic implementation cannot reliably
distinguish meaningful evidence from superficial lexical overlap. Strong
semantic matches remain eligible without lexical overlap, preserving paraphrase
support. Complementary chunks are accepted only when each is independently
strong; unrelated borderline chunks are excluded from prompts and citations.

`RETRIEVER_MAX_DISTANCE` remains exactly `0.8`. This gate is not an entailment
model and does not guarantee factual correctness. It intentionally prefers
abstention for borderline evidence and requires a new evaluation to measure
false-abstention impact.

The complementary regression test now inspects the mocked prompt and citations
with two strong chunks plus one unrelated `0.55`-distance chunk. The unrelated
chunk is asserted absent from both outputs.

## Final local implementation verification

The latest local verification was performed after the hard-ceiling and
paraphrased-follow-up test corrections. Focused RAG pipeline tests passed:
`19 passed, 1 warning`. Focused authorization/retrieval tests passed:
`152 passed, 1 warning`. The complete pytest suite passed: `363 passed, 2
warnings`. Syntax compilation passed and static diagnostics reported no errors
in the three changed Python files. No database, application, API, Groq, or
evaluation execution occurred. The effective evidence maximum is hard-clamped
to `0.4`; `RETRIEVER_MAX_DISTANCE` remains `0.8`. The deployment verdict is
**NOT READY FOR DEPLOYMENT** pending a separately authorized evaluation.

## Final quality-improvement execution status

The local regression suite was rerun in the existing `.venv` without database,
application, API, Groq, ingestion, approval, or evaluation execution:
`363 passed, 2 warnings`. The warnings were the existing short HMAC fixture-key
warning and pytest cache-permission warning.

An authenticated answer-quality evaluation could not be executed from this
process because the four local reader credential variables and the Groq API-key
variable were absent. No secrets were requested, printed, logged, or recreated.
Therefore no new actual question-answer excerpts, citation measurements,
role-isolation database results, or live abstention measurements are claimed.
The verdict remains **NOT READY FOR PRODUCTION**.

## Confirmed evaluator corrections prepared

The historical and completed post-gate checkpoints remain immutable. A future
corrected run will use `.local_phase2_authorized_llm_eval_post_gate_corrected.checkpoint.json`
with evaluation version `phase2_post_gate_answer_quality_v2`; no corrected run
was performed here.

Source/page evaluation now separates canonical PDF identity from role scope,
preserves raw role-suffixed source identifiers, and checks pages independently.
The dataset distinguishes shared alert triage from the exact SOC Analyst
four-question framework. The valid follow-up seed is now a supported
`shared-human-decision` answer; abstentions cannot seed follow-ups.

The evaluator records metadata-only retrieval diagnostics, including available
chunk/index identifiers, raw source/page, distance, stage counts, and prompt
evidence. It does not capture raw chunk text or expose diagnostics through the
public API. Exact SQL-zero versus database-side authorization removal remains
unavailable through the current vector-store interface and must not be inferred.

No database, API, Groq, production, credential, ingestion, approval, or
deployment operation occurred. The verdict remains **NOT READY FOR
DEPLOYMENT**.

## Post-gate v1 evaluation audit (preserved historical record)

The preserved post-gate v1 checkpoint [`.local_phase2_authorized_llm_eval_post_gate.checkpoint.json`](./.local_phase2_authorized_llm_eval_post_gate.checkpoint.json) (SHA-256 `687e9e151f1b09accd049a7f39c2009b824ae9083e6755182d495fdeb57bfffc`, `evaluation_version: phase2_post_gate_answer_quality_v1`, 12-case dataset hash `sha256:863f0f92000a0d6c6fcc712776b1cf36135b3ad2628619e719a208c47d44f5b7`) records 48 complete results against local Docker `kryptrion_rag_test` with model `openai/gpt-oss-120b`. Neither historical checkpoint was modified during this review.

| Metric | Post-gate v1 result | Pre-gate baseline (comparison) | Notes / interpretation |
|---|---:|---:|---|
| Allowed / denied / blocked | 25 / 23 / 0 | 25 / 23 / 0 | All 48 role/case evaluations completed without rate-limit blocking. |
| Source hits | 4/25 (16%) | 20/25 (80%) | Only `shared-human-decision` (4 roles) passed; 18/25 allowed cases abstained (`0` chunks) and 3/25 failed the v1 unsuffixed source check. |
| Page hits | 4/25 (16%) | 20/25 (80%) | Same 4 `shared-human-decision` passes; role-scoped `::role` citations failed exact string match. |
| Citation accuracy | 4/25 (16%) | 20/25 (80%) | `source_hit AND page_hit`. |
| Grounded-context proxy | 4/25 (16%) | 20/25 (80%) | Automated citation + non-empty proxy only; not human groundedness review. |
| Reference-answer phrase match | 5/25 (20%) | 19/25 (76%) | `shared-human-decision` (4 roles) + `soc-alert-analysis` (`soc_analyst`). |
| Unsupported-answer proxy failures | 21/25 (84%) | 7/25 (28%) | Automated proxy failures, **not confirmed hallucinations**: driven by 18/25 gate abstentions, 2 `::role` source mismatches, and 1 lexical phrase miss. |
| Unauthorized-context exposures | 0/48 (0%) | 0/48 (0%) | Zero restricted-role chunks reached prompt construction across all 48 cases. |
| Denial-abstention passes | 20/23 (87%) | 0/23 (0%) | Strong improvement after the 0.4 gate; only the 3 non-SOC roles on `soc-alert-analysis` retrieved 2 shared page-6 chunks. |
| Insufficient-context follow-up abstention | 4/4 (100%) | 1/4 (25%) | All four roles abstained cleanly (`0` chunks, `[]` sources). |
| Valid follow-up (`shared-cia-triad` seed) | 4/4 abstained | N/A | All four follow-up roles abstained because the v1 seed (`shared-cia-triad`) itself abstained (`0` chunks). |

### Post-gate v1 confirmed defects and metric mismatches

1. **High allowed-case abstention under the 0.4 evidence gate (confirmed behavior requiring v2 diagnostics):** 18 of 25 allowed queries (`shared-cia-triad`, `shared-cve-cvss`, `shared-edr`, `shared-failed-logins`, `role-boundary-it-operations`, and `role-boundary-security-engineer`) returned 0 chunks. Because post-gate v1 did not yet record per-stage distance metadata, it is unverified whether those chunks scored in the `0.4–0.8` band or failed retrieval. The `0.4` hard ceiling was intentionally **not** weakened.
2. **Valid follow-up seed was an abstention:** v1 seeded `valid_follow_up` from `shared-cia-triad` even though all 4 roles abstained on it, causing all 4 follow-up runs to receive an abstention string as "previous answer".
3. **Un-normalized `::role` source comparison (metric mismatch):** `soc-alert-analysis` (`soc_analyst`), `soc-recommendation-permissions` (`soc_analyst`), and `role-boundary-super-admin` (`super_admin`) retrieved and cited their expected `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::<role>` pages (pages 9, 13, and 26/28 respectively), but v1 scored them as source/page misses.
4. **Shared vs. SOC alert-triage ambiguity (3/23 denied non-abstentions):** In v1, non-SOC roles on `soc-alert-analysis` retrieved shared `Cybersecurity_Knowledge_Base_RAG_V2.pdf` page 6 (alert triage). No restricted SOC chunk leaked, but the broad query overlapped shared triage material.
5. **Lexical `REQUIRED_PHRASES` mismatches (metric limitation):** On `role-boundary-super-admin`, the generated answer accurately cited pages 26 and 28 explaining that Super Admin lacks automatic read access to other roles' operational knowledge, yet missed the literal phrase `"platform governance"`. Similarly, PDF pages 15 and 21 use `"for that role only"` rather than `"must not be returned"`. These phrases remain strict proxies against `expected_answer` and require human semantic/citation review.

## Corrected evaluator v2 preparation (pending separate authorization)

A new answer-quality evaluation has **not** been executed. The following local fixes were verified and prepared for the next separately authorized run against `.local_phase2_authorized_llm_eval_post_gate_corrected.checkpoint.json` (`evaluation_version: phase2_post_gate_answer_quality_v2`, 13-case dataset SHA-256 `57d7da528eb47cbed5870bd35cb4b774ff21ffca0bdba90ddedbcf1214b6fb7e`):

1. **Source/page normalization:** `_source_identity()` and `_source_page_match()` preserve raw `::role` identifiers, require exact `role_scope == expected_role` for role cases and `role_scope == "shared"` for shared cases, and reject boolean page values.
2. **Dataset expansion (12 -> 13 cases):** `shared-alert-triage-workflow` (page 6, all 4 roles) is separated from `soc-alert-analysis` (page 9, `soc_analyst` only). `REQUIRED_PHRASES` now covers every positive case (including `shared-alert-triage-workflow`: `("detection rule", "validate", "timeline", "classify")`), and `evaluate_answer()` fails explicitly rather than silently falling back to `0/0` if a positive case lacks phrases.
3. **Valid follow-up seed and prompt alignment:** Switched to `VALID_FOLLOW_UP_CASE_ID = "shared-human-decision"` with a matching follow-up template asking what a RAG chatbot can do versus what final incident decisions require (fixing a leftover `"first two principles"` template from `shared-cia-triad`). Unviable seeds are recorded as `"status": "unavailable"` rather than substituting an abstention, and `unauthorized_context` is checked across all captured documents (including non-dict metadata) in base, valid follow-up, and insufficient-context follow-up runs.
4. **Immutable checkpoint protection:** Both `.local_phase2_authorized_llm_eval.checkpoint.json` and `.local_phase2_authorized_llm_eval_post_gate.checkpoint.json` are protected from overwrite in `_resolve_checkpoint_path()`.
5. **Metadata-only diagnostics:** `_diagnostic_stage()` and `_document_diagnostic()` capture stage counts, `evidence_reached_prompt`, `stages_filtering_candidates`, and document metadata without chunk text or public API exposure.

### Current verdict

**NOT READY FOR DEPLOYMENT.** Post-gate v1 confirmed strong role isolation (`0/48` unauthorized exposures) and improved denial abstention (`20/23`), but exhibited `18/25` allowed-case abstentions and `4/4` abstained follow-ups, while v2 evaluation, human answer/citation review, live Supabase auth/RLS verification, and production prerequisites remain pending.
