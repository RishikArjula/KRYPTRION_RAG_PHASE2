# KRYPTRION Phase II Local Validation Runbook

## Safety boundary

Use only the disposable local target:

`127.0.0.1:54321/kryptrion_rag_test`

Do not use production Supabase URLs, credentials, migrations, ingestion, approval, cleanup, or deployment during validation.

## Preconditions

The integrated PowerShell process must contain these existing variables without printing their values:

- `KRYPTRION_LOCAL_SOC_READER_PASSWORD`
- `KRYPTRION_LOCAL_SECURITY_READER_PASSWORD`
- `KRYPTRION_LOCAL_IT_READER_PASSWORD`
- `KRYPTRION_LOCAL_ADMIN_READER_PASSWORD`
- `KRYPTRION_LOCAL_APPROVAL_EXECUTOR_PASSWORD`

Docker must be available at:

`C:\Users\arjul\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe`

## Consolidated command

Run once from the project root:

```powershell
cmd.exe /d /c '"C:\Users\arjul\Desktop\RAG\Kryptrion_RAG\ADV_RAG\.venv\Scripts\python.exe" ".local_phase2_master_completion.py" > "local_phase2_master_completion.log" 2>&1'
$pythonExitCode = $LASTEXITCODE
Write-Host "PYTHON_EXIT_CODE=$pythonExitCode"
```

`cmd.exe` is intentional here: Python and the HTTP client may write normal
diagnostic logging to stderr. Redirecting both streams inside `cmd.exe` prevents
Windows PowerShell from converting native stderr into a misleading
`NativeCommandError`. The reported `PYTHON_EXIT_CODE` is the authoritative
completion status; inspect the complete log before interpreting any HTTP line.

This command performs local read-only target verification, approved-document metadata/chunk checks, synthetic-fixture checks, reader permission checks, role-isolated retrieval checks, authenticated API/RAG checks with a non-external test model, and evaluation-dataset retrieval measurements. It does not rerun pytest.

Retrieval now rejects pgvector matches whose cosine distance exceeds the
configured `RETRIEVER_MAX_DISTANCE` (default `0.8`), and the application repeats
that relevance check immediately before prompt construction. The live runner
reports retrieved source/page/distance details if the abstention assertion
fails.

For the authorized Groq answer-quality evaluation, run once from the same
integrated PowerShell process that contains the existing local reader
credentials and configured Groq key:

```powershell
cmd.exe /d /c '"C:\Users\arjul\Desktop\RAG\Kryptrion_RAG\ADV_RAG\.venv\Scripts\python.exe" ".local_phase2_authorized_llm_eval.py" > "local_phase2_authorized_llm_eval.log" 2>&1'
$pythonExitCode = $LASTEXITCODE
Write-Host "PYTHON_EXIT_CODE=$pythonExitCode"
```

Review the complete `LOCAL_AUTHORIZED_LLM_EVALUATION` JSON only when
`PYTHON_EXIT_CODE=0`. It contains actual denominators and counts for source/page
retrieval, reference-answer matching, grounded context, citation accuracy,
denial abstention, follow-ups, and unauthorized prompt context. The evaluator
does not ingest, approve, delete, or modify database records.

The evaluator resumes from the local checkpoint file
.local_phase2_authorized_llm_eval.checkpoint.json. That checkpoint contains
only dataset IDs, role results, answers, citations, and sanitized status fields;
it never contains credentials or connection passwords. Defaults are five
rate-limit retries, a five-second exponential backoff base capped at 60 seconds,
and a three-second delay between successful Groq-backed requests. These may be
adjusted for the local run with KRYPTRION_EVAL_MAX_RATE_LIMIT_RETRIES,
KRYPTRION_EVAL_BACKOFF_BASE_SECONDS, KRYPTRION_EVAL_BACKOFF_MAX_SECONDS, and
KRYPTRION_EVAL_SUCCESS_DELAY_SECONDS without changing project configuration.

## Required interpretation

- `DOCUMENTS`, `SYNTHETIC_FIXTURE`, `READER_PERMISSIONS`, `ROLE_RETRIEVAL`, and `AUTHENTICATED_API_RAG` must complete successfully.
- `EVALUATION` must be reviewed for source/page hits and unauthorized leaks.
- The separate authorized Groq evaluator is the only method for answer correctness, groundedness, citation accuracy, unsupported-answer proxy, and abstention measurements; do not substitute the fake-LLM master runner for these metrics.
- Any database discrepancy must be reported before repair. Do not change records to satisfy the checks.

## Deployment gate

Do not deploy until live local results prove all four role boundaries, correct citations, grounded answers, safe abstention, preserved synthetic data, and the production prerequisite review is complete. The current status is **NOT READY FOR DEPLOYMENT**.

## Completed Groq evaluation interpretation

The authorized evaluator completed with `PYTHON_EXIT_CODE=0`; do not rerun it
merely to reproduce this audit. The preserved checkpoint
[`.local_phase2_authorized_llm_eval.checkpoint.json`](./.local_phase2_authorized_llm_eval.checkpoint.json)
contains 48 complete results: 25 allowed and 23 denied, with 0 blocked. The
model was `openai/gpt-oss-120b` and the database was local Docker
`kryptrion_rag_test`.

Recorded automated results are: source hits 20/25, page hits 20/25, citation
accuracy 20/25, grounded-context proxy 20/25, reference-answer phrase matches
19/25, unsupported-answer proxy failures 7/25, unauthorized-context exposures
0/48, denial-abstention 0/23, and follow-up abstention 1/4. These are proxies,
not human-verified answer correctness or hallucination scores.

The 0/23 denial result must be treated as a security/functionality failure:
every denied request still supplied four retrieved chunks, even where the model
said the answer was unavailable. The strict detector correctly refuses to count
that as abstention. Shared-only answers did not expose restricted role chunks
(0/48 unauthorized-context exposures), but shared authorization does not make
irrelevant evidence sufficient for a denied question.

The raw 20/25 source/page result is affected by evaluator identity matching:
role-specific stored sources use `KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf::<role>`
while the dataset uses the unsuffixed PDF name. Resolve and review that
normalization before using the score as a release gate. The seven unsupported
proxy failures include this mismatch and lexical phrase/tokenization false
negatives; they are not a measured hallucination rate.

Deployment remains **NOT READY FOR DEPLOYMENT** until the evaluator/source
normalization is reviewed, genuine insufficient-evidence queries abstain before
prompt construction, human answer and citation review is complete, and all
production prerequisites are independently verified.

## Historical local relevance-gate verification

This section records the earlier pre-correction verification. The former
moderate corroboration and numeric-section policy is obsolete. The active
pipeline performs authorization and cosine-distance filtering before prompt
construction, keeps `RETRIEVER_MAX_DISTANCE=0.8`, and accepts only individually
strong evidence with an effective hard maximum of `0.4`. Unauthorized chunks
are filtered before the gate and cannot reach the LLM.

Historical/intermediate verification completed without Groq or database access
(superseded by the final verification record below):

```text
Focused: 36 passed, 1 warning
Full suite: 358 passed, 2 warnings
Syntax compilation: PASS
Static diagnostics: no errors
```

The warnings are the pre-existing short HMAC test-key warning and pytest cache
permission warning. The gate is heuristic because no local cross-encoder or
answerability model is available. Re-test with paraphrased valid questions and
the completed PDF corpus before using it as a production release gate.

Next action: obtain explicit authorization for one local, read-only resumed
evaluation using the existing Groq checkpoint workflow. Do not delete or reset
the checkpoint, rerun ingestion/approval, change the threshold, or connect to
production. Review denial abstention, follow-up abstention, valid-answer recall,
source/page citations, and false-abstention examples. Until that is complete,
the status is **NOT READY FOR DEPLOYMENT**.

## Corrected evidence selection

Before the next evaluation, confirm that [rag_pipeline.py](./src/rag_pipeline.py)
uses `_select_sufficient_evidence()` after authorization and distance filtering.
The function returns only selected documents; it does not merely approve the
whole candidate list. Therefore weak candidates are excluded from prompt text
and citations even when another chunk is strong.

The SQL retrieval threshold remains `RETRIEVER_MAX_DISTANCE=0.8`. The active
strong-evidence threshold is effectively capped at `0.4`; no moderate-distance
or lexical-overlap fallback admits evidence. Strong matches do not require
lexical overlap.

Historical/intermediate post-correction verification (superseded by the final
verification record below):

```text
Focused retrieval/vector/pipeline tests: 38 passed, 1 warning
Authorization tests: 140 passed, 2 warnings
Full suite: 360 passed, 2 warnings
Syntax compilation: PASS
Static diagnostics: no errors
```

The previous Groq evaluation was not rerun and its checkpoint/log remain
unchanged. The next action is one separately authorized local evaluation to
measure real false-abstention and valid-answer behavior, inspect prompt/source
exclusion, and review citations. Do not deploy; status remains
**NOT READY FOR DEPLOYMENT**.

## Borderline-evidence policy

The local gate deliberately rejects the entire `0.4–0.6` distance band. Only
individually strong vector matches at or below the configured threshold, with an
effective hard maximum of `0.4`, are
passed to prompt construction. Strong semantic paraphrases do not require
lexical overlap. Complementary evidence is supported only when every accepted
chunk independently meets the strong-vector criterion; unrelated borderline
chunks remain excluded from prompt content and citations.

The SQL retrieval bound remains `RETRIEVER_MAX_DISTANCE=0.8`. The secondary
gate is a deterministic conservative heuristic, not semantic entailment and not
a factual-answer guarantee. It may produce false abstentions and must be
evaluated against valid paraphrased questions before deployment consideration.

## Final local verification record

Focused RAG pipeline tests: `19 passed, 1 warning`. Focused
authorization/retrieval tests: `152 passed, 1 warning`. Complete pytest suite:
`363 passed, 2 warnings`. Syntax compilation passed and static diagnostics found
no errors. These checks did not access the database, application, APIs, Groq,
or evaluation workflow. The effective evidence threshold is hard-clamped to
`0.4`, while `RETRIEVER_MAX_DISTANCE` remains exactly `0.8`. Deployment status
is **NOT READY FOR DEPLOYMENT** until the separately authorized evaluation is
completed and reviewed.

## Final quality-improvement execution status

The complete local regression suite passed: `363 passed, 2 warnings`. The
warnings were the existing short HMAC fixture-key warning and pytest
cache-permission warning. No database, application, API, Groq, ingestion,
approval, or evaluation operation was performed.

The next required action is a single bounded authenticated local evaluation
from the integrated terminal where the existing local reader credentials and
Groq configuration are already available. This process lacked those variables,
so no secrets were requested, printed, logged, or recreated. Until actual
endpoint answers, citations, role isolation, and abstention behavior are
measured, deployment status is **NOT READY FOR PRODUCTION**.

## Corrected evaluation preparation

Do not reuse or overwrite either existing evaluation checkpoint. The corrected
evaluator will use `.local_phase2_authorized_llm_eval_post_gate_corrected.checkpoint.json`
and evaluation version `phase2_post_gate_answer_quality_v2`, validating the
dataset hash, model, and local database target before execution.

Canonical source identity, role scope, raw source identifiers, and page matches
are evaluated separately. The dataset contains distinct shared alert-triage and
SOC-specific framework cases. A valid follow-up requires a prior supported
answer with authorized evidence; an abstention is marked unavailable.

Future runs record metadata-only retrieval diagnostics without raw chunk text or
public API exposure. The current vector-store interface cannot expose the
pre-SQL candidate set, so exact SQL-zero versus database-side authorization
removal remains an explicit limitation.

No corrected evaluation has been run. Deployment remains **NOT READY FOR
DEPLOYMENT** until the corrected evaluation and manual review are complete.

## Post-gate v1 checkpoint summary (immutable historical baseline)

The preserved post-gate v1 checkpoint [`.local_phase2_authorized_llm_eval_post_gate.checkpoint.json`](./.local_phase2_authorized_llm_eval_post_gate.checkpoint.json) (`phase2_post_gate_answer_quality_v1`, 12 cases, 48 results: 25 allowed, 23 denied, 0 blocked) recorded:

- Unauthorized-context exposures: `0/48`
- Denial abstention: `20/23` (3 non-SOC roles on `soc-alert-analysis` retrieved 2 shared page-6 chunks)
- Insufficient-context follow-up abstention: `4/4`
- Source hit / page hit / citation accuracy / grounded-context proxy: `4/25` each
- Reference-answer matches: `5/25`; unsupported-answer proxy failures: `21/25` (not confirmed hallucinations: 18/25 allowed queries abstained under the `0.4` gate, 2 had `::role` source mismatches, and 1 missed a lexical phrase)
- Valid follow-up: `4/4` abstained because the v1 seed (`shared-cia-triad`) itself abstained.

## Corrected evaluator v2 launch specification (requires separate explicit approval)

Do not execute any Groq or external LLM evaluation without explicit operator authorization. When authorized, run from the integrated PowerShell session holding the existing local reader credentials and Groq key:

- **Target database:** `127.0.0.1:54321/kryptrion_rag_test` (local Docker read-only)
- **Model:** `openai/gpt-oss-120b` (`LLM_PROVIDER=groq`, pinned in memory)
- **Dataset:** `data/evaluation/phase2_pdf_qa_dataset.json` (13 cases; canonical SHA-256 `57d7da528eb47cbed5870bd35cb4b774ff21ffca0bdba90ddedbcf1214b6fb7e`)
- **Evaluator version:** `phase2_post_gate_answer_quality_v2`
- **Checkpoint path:** `.local_phase2_authorized_llm_eval_post_gate_corrected.checkpoint.json` (neither historical checkpoint is modified)
- **Command:**

```powershell
cmd.exe /d /c '"C:\Users\arjul\Desktop\RAG\Kryptrion_RAG\ADV_RAG\.venv\Scripts\python.exe" ".local_phase2_authorized_llm_eval.py" > "local_phase2_authorized_llm_eval_post_gate_corrected.log" 2>&1'
$pythonExitCode = $LASTEXITCODE
Write-Host "PYTHON_EXIT_CODE=$pythonExitCode"
```

Note before staging/production ingestion: verify and restore the clean `data/roles/KRYPTRION_ROLE_BASED_KNOWLEDGE.pdf` (SHA-256 `3DC5AE7749F771AAD1ACAF0D0191E462897EDDA4D6E7085C3CEEEDA4FC9016B1`), as the working copy currently has a 64-byte prefix before `%PDF-1.4`. Also complete credential rotation/revocation checks before production use.
