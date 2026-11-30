# Progress Diary — ITDR Identity Incident Builder

**Where this lives:** `~/itdr-agent` (private GitHub `ghost1226/itdr-agent`) since 2026-10-12. The copy inside `~/ai-agents-class` is frozen.

---

## State as of 2026-11-29

- **Real-data status fix + 4-file shortlist (pi brief 2026-11-29) DONE, reviewed by Jessica (715 pass, synthetic fixtures unchanged, importer reproduces `alerts.jsonl`), committed `ec5f75c` 2026-11-30. Also records `5178581` (torq-ideas PROGRESS commit, 2026-11-25):** REAL_00x alerts no longer carry a status. `scripts/import_splunk_azuread.py` stops writing the invented `{"errorCode": 0, "failureReason": ""}` on a risk detection — absence is the honest marker, because a detection carries no sign-in result and an invented 0 claims a success the source never recorded. Regenerating `data/fixtures_real/` changes only `alerts.jsonl` (the 3 REAL records lose `status`); `sign_ins.jsonl`, `risk_detections.jsonl`, `users.jsonl`, `directory_audits.jsonl`, `ground_truth.jsonl` and `NOTICE.md` are byte-identical. `summary.stage()` now returns **"Not in the data (risk detection only)"** for a missing or unknown status; only an `errorCode` of 0 in the data says "Successful (session created)". Every other `errorCode, 0` default in `summary.py` (sign-in counts, `_short_what`, `_outcome`, the tool-result denied count) and `investigator.py` (the model summary's `failed_sign_ins`, both MFA-fatigue checks) now treats a missing status as unknown, never as success: `_sign_in_counts` gains an unknown bucket (5-tuple), `_outcome` returns "No result in the data", `summarize_tool_result` adds `unknown_sign_ins`. `data/fixtures/` is byte-identical. 5 new tests; **715 pass** (was 710). Task B: `~/itdr-real-data/briefs/splunk-shortlist.md` shortlists 4 more Azure AD/Entra files from `splunk/attack_data` (T1110.001 x2, T1185, T1098.005) with path, technique, LFS size, what the yml shows and whether it has a successful sign-in; GitHub API reads only, no LFS objects, no 403/429. No commit this session (the brief forbids commits); checklist `checklists/real-data-status.md`.
- **Current checkpoint:** Checkpoint 7 (live evaluation) is **complete** — all 7 checkpoints are done. The partner's half merged 2026-10-16 (`33c00f8`), `--combine` produced 30/30 runs in `eval/final/` (`0924fc3`), and README + `PROJECT_BRIEF.md` are finished.
- **Optional public real-data set (Splunk `attack_data`) DONE, committed `8c79316` after Jessica's review (2026-11-14):** new `scripts/import_splunk_azuread.py` (stdlib, deterministic, LF/UTF-8 on every read/write) turns the two public T1110.003 logs in `data/sources/splunk_attack_data/` into `data/fixtures_real/` — 31 sign-ins, 3 risk detections, 3 alerts (`REAL_001`–`REAL_003`), 31 bare profiles, an empty `directory_audits.jsonl`, 3 ground-truth rows, and a `NOTICE.md` crediting Splunk/Apache-2.0. `ITDR_FIXTURES_DIR` now loads a folder (unset = the committed synthetic default, unchanged; set = the four required files or a clear error, **never** a silent fallback), `FixtureStore` takes an optional `risk_detections` list and builds a `risky_user_report` from detections, and `_parse` handles the real 7-digit fractions and one-digit hours. 15 new tests (`tests/test_real_data.py`), windows-compat write registry extended; **703 tests pass**. Offline REAL_001–REAL_003: the store loads (3 alerts / 31 sign-ins / 3 detections); the README orchestrator path (Investigator → Adjudicator → review) now passes the anonymization gate — `ALLOWED_EMAIL_DOMAINS` adds `splunkresearch.com` (public Splunk `attack_data`, Apache-2.0, AGENTS.md rule 1) and still refuses every other non-synthetic domain — and each alert gives **INSUFFICIENT_DATA** (critical gap: profile present, 0 in-window sign-ins, 0 audits), 3 code pre-fetches, 0 model calls, nothing refused; the detection-based risk report is high / atRisk. The GUI offline mode (`GuiRun`, non-interactive) on REAL_001 finishes `done` with 3 tool calls and 0 model calls. `data/fixtures/` and `eval/` are untouched; the evaluation numbers stay synthetic-only. No commit hash yet: **uncommitted, awaiting Jessica's review**.
- **Windows-compatibility pass (2026-10-23) DONE:** the partner reported on 2026-10-22 that parts of the project won't run on Windows (no list yet). Survey: the code was already pathlib-only with UTF-8 on every read and write, no shell scripts, no `shell=True`, no signals; the gaps were around it. Fixed: `.gitattributes` (`* text=auto eol=lf`), `newline="\n"` on all 7 text writes (fixtures, audit log, run traces, eval state/raw/results) so regeneration stays byte-identical on Windows, the CLI reconfigures stdout to UTF-8, README Windows setup (`py -3.14 -m venv`, `.venv\Scripts\activate`, `copy`, `whisper-server.exe` from a build-numbered whisper.cpp release), and `.github/workflows/tests.yml` runs pytest + `check_progress.py` on `windows-latest` and `ubuntu-latest` (no secrets). Red `d6d753b` → green `079c2a0`; **603 tests pass** locally. The partner's first item arrived as a direct push to main on 2026-10-22 (`19fec28`: `%-d` in `summary._span`, which Windows strftime rejects; `.day` now), merged `69218f2` and pinned by a test (`c5ad3c6`). First Windows CI run (`b7eedeb`): Ubuntu green, Windows 3 failures, all one cause: three tests read `app.py` with `read_text()` and no encoding, and Windows' default cp1252 cannot decode byte 0x8f (the ● bullet, U+25CF, in the report HTML at app.py line 1202). Fixed `71d6d0d`: every test read of a repo file passes `encoding="utf-8"`. **Second CI run (`ff5f72b`): both jobs green, 603 passed + 1 skipped (the .venv skip) on windows-latest and ubuntu-latest, `check_progress.py` exit 0 on both.** Still open: the rest of the partner's list, if any.
- **Opus live test + bad-reply retry (2026-10-23) DONE:** Joe's live GUI test on `anthropic/claude-opus-5.5` (his paid key; Nemotron free was down all day). 3 of 9 runs finished (ALERT_006 FALSE_POSITIVE 0.75, ALERT_008 FALSE_POSITIVE 0.85, ALERT_010 INSUFFICIENT_DATA); 6 died with a bare `JSONDecodeError` at different points, while ALERT_001 ran clean from the CLI on the same model minutes later (SUSPICIOUS 0.72, 6 calls) and two direct probes returned clean JSON. Cause: some replies on OpenRouter's Anthropic route are not JSON (one probe came back `finish_reason=content_filter` with no content); the wrappers had no retry and the trace kept only the error's class name. Fix: both OpenRouter wrappers retry a non-JSON reply once, then raise `BadReplyError` with the finish reason and a 300-char sample; `RunTrace.record_error` keeps the message. Red `95565c2` → green `6fc286a`; **610 tests pass**. The six alerts get rerun in the GUI after the restart.
- **Opus fixes (2026-10-23) DONE (Joe: "yes" to all three, about 11:10 AM):** the reruns on the bad-reply build showed what the route sends: ALERT_009 got a sentence of prose before the JSON, ALERT_003 got a markdown wrap-up instead of `{"action": "final"}`, and the same prompt at temperature 0 returns the same text, so a plain retry cannot help. (1) `_first_json_object` + `_json_in` take the JSON object embedded in prose; when there is none, the retry adds one user turn (`INVESTIGATOR_JSON_NUDGE` / `ADJUDICATOR_JSON_NUDGE`) asking for JSON only; the real 003/009 replies are test fixtures. Red `72993bf` → green `ed690c7`. (2) The queue page no longer reruns every 2 s while a batch runs (it flashed): one caption updates in place (`_batch_progress_line`: alert, n of total, model calls, tokens in/out, seconds; `GuiRun` keeps `orchestrator`, `meter`, `started`) and the page redraws only when a run parks or finishes. Red `ebc463e` → green `e7dee65`. (3) Voice: `z run all high|medium|low|none alerts` runs that severity (`run_level`, by `riskLevelAggregated`), `z run all checked alerts` runs the ticked rows (`run_checked`), plain `z run all` unchanged; hint and README rows. Red `0b0b944` → green `7e09eb3`. **628 tests pass.**
- **Every model reply in the run trace (2026-10-23) DONE:** the bad-reply retry kept the finish reason and a sample only when both tries failed, so a run that worked left no evidence of what the OpenRouter route sent. `RunTrace` now has `record_llm_reply(stage, finish_reason, sample)` writing to a new `llm_replies` list carried by `to_dict`; the sample is the reply's first 300 characters, never the full text. Both wrappers in `__main__.py` call an optional `on_reply` hook on every attempt, success or failure (`investigation` / `adjudication` stages), and the orchestrator wires each agent's LLM to the trace alongside `target.trace`. Red `ad052db` → green `d278a4d`; **635 tests pass** (was 628; +7). No fixture or prompt change.
- **Windows self-audit, second pass (2026-10-23) DONE:** Joe: do it ourselves, don't wait for the partner's list. CI already runs the full suite (now 636 tests, including the Streamlit GUI tests) on `windows-latest` and `ubuntu-latest`. The audit found one residual gap: three `subprocess.run(..., text=True)` git calls named no encoding, so Windows decodes with cp1252. `scripts/check_progress.py` reads commit subjects (UTF-8 from git) and never catches, so a subject with a cp1252-undefined byte (the same `0x8f` that broke the app.py test read) would crash CI's last step; `orchestrator._tree_is_dirty` swallows the same error and would call a dirty tree clean, dropping the `+dirty` suffix. All three now pass `encoding="utf-8", errors="replace"`, pinned by an AST test over the package, `scripts/` and `app.py`. Red `0055331` → green `029611c`; **636 tests pass**. **Correction (2026-10-23, Jessica's review):** that fix is about *decoding* git output, not the crash: Windows CI on `c9f13d8` died with a `UnicodeEncodeError` *printing* a subject's `→` to cp1252 stdout, now fixed in `scripts/check_progress.py` by its own stdout UTF-8 guard (fix 1).
- **Eval provenance + README truth pass (2026-10-23) DONE:** open problem #17 — `raw.jsonl` records carried the model and day but no code version, so a locked score could not be tied to a commit. `scripts/evaluate.py` `run_evaluation` now stamps every `raw.jsonl` and `interruptions.jsonl` record with the short commit hash (computed once per session via `orchestrator._git_short_hash`), and `--combine` carries it through. README's stale "550 tests" is corrected to 637 and the evaluation section now states the provenance field. Red `d1005be` → green `39d61a2`; **637 tests pass**.
- **Per-call reply log (2026-10-23) DONE, and the finish-check rule added (commit `c9f13d8`):** the per-call reply log landed as `llm-reply-trace` (Red `ad052db` → green `d278a4d`; What's Done below). New rule for Pi (2026-10-23, "Pi builds, Jessica checks" split): **write `checklists/<task>.md` before the code and run `python scripts/finish_check.py checklists/<task>.md` before saying done**; the checker fails any unticked step or missing/empty output, and `checklists/README.md` explains the format. The rule landed mid-session, so `checklists/reply-log.md` (8/8, the reply-log task) and `checklists/rerun.md` (8/8) were backfilled; both PASS `finish_check`. Jessica reviews the diff, the tests, and the checklist when Pi reports.
- **One-command re-run ready (2026-10-23) DONE:** `scripts/rerun.py` encodes Joe's post-fix plan (ALERT_006 x3, ALERT_004 x3, ALERT_009 and ALERT_010 once each), groups the alerts by run count, and drives the same eval harness so the daily 45-request budget and the resume state are shared in `eval/rerun/`; `--dry-run` is the offline harness check, `--live` spends free requests, and it prints each planned alert's per-run verdict against the ground truth. `--alerts`/`--runs` override the plan. Dry-run harness check: 8 of 8 planned runs match. Red `7644fe6` → green `6005d28`; **647 tests pass**. Ready to fire when the Nemotron free endpoint is back; review items 3 and 5 still wait on those runs.
- **Live re-run attempt (2026-10-23) BLOCKED — endpoint still down:** fired `python scripts/rerun.py --live`. The Nvidia free route is still offline: the first request to `nvidia/nemotron-3-super-120b-a12b:free` came back `fatal:404` ("Provider returned error … Not found for account"), so **1 request spent, 0 of 8 runs**. The attempt is recorded in `eval/rerun/interruptions.jsonl` at commit `789a879` (that file was later removed, but `eval/rerun/` is evidence and stays committable; only `eval/**/dry_run/` is ignored — corrected 2026-10-23, Jessica's review). When the endpoint is back, `python scripts/rerun.py --live` continues from `eval/rerun/` (shared budget/resume).
- **Five fixes from Jessica's review (2026-10-23) DONE:** (1) `scripts/check_progress.py` prints commit subjects and Windows CI crashed with `UnicodeEncodeError` on a `→` in a subject (`c9f13d8`), so it now reconfigures its own stdout to UTF-8 like the CLI and `rerun.py`, with a test; PROGRESS corrected — the earlier subprocess `encoding=` fix is about decoding git's output, not that crash. (2) README test count 637 → 650. (3) `run_evaluation` now scopes a subset run's `results.md` to the alerts actually in scope and their real run count (it said "0 of 30" for the 8-run re-run plan), with a test; the stale `eval/rerun/results.md`/`interruptions.jsonl` are removed. (4) `.gitignore` ignores only `eval/**/dry_run/`; `eval/rerun/` results, raw and interruptions are evidence and are committed like `eval/final/` (corrected 2026-10-23, Jessica's review). (5) the eval `raw.jsonl` commit stamp carries `+dirty` when `orchestrator._tree_is_dirty()`, matching the audit line, with tests. Red `7a3475b` → green `89616da`; **650 tests pass**. Checklist `checklists/review-fixes.md` (12/12 PASS).
- **Test-cases table (Task A, 2026-10-23) DONE:** `scripts/test_cases_table.py` reads `eval/final/raw.jsonl`, `eval/after-fix/raw.jsonl` and `data/fixtures/ground_truth.jsonl` and writes `docs/test-cases.md`: one row per alert with the scenario, expected verdict, each run's verdict and confidence, MITRE expected vs observed, and a one-line note for every run that misses. Deterministic (a test proves the committed file equals a fresh render); README links it. Red `fe5cdb0` → green `f91d4e5`; **660 tests pass**. Checklist `checklists/test-cases-table.md` (7/7 PASS).
- **Workflow diagram (Task B, 2026-10-23) DONE:** `PROJECT_BRIEF.md` section 5 now carries a Mermaid `flowchart TD` in the brief's order — Alert → Pre-fetch (code) → Investigator tool loop → Dossier → Adjudicator → Guards (confidence, thin evidence, MITRE evidence) → Analyst question if needed → Containment review (approve / edit / reject) → Audit log — with the existing flow line and step table unchanged. `tests/test_project_brief.py` extracts the mermaid block and checks every stage and their order. Red `d926504` → green `70afcdc`; **663 tests pass**. Checklist `checklists/workflow-diagram.md` (5/5 PASS).
- **Reasoning tokens in the meter (Task C, 2026-10-23) DONE:** OpenRouter's `usage.completion_tokens_details.reasoning_tokens` (seen on Opus) is now counted. `TokenMeter` keeps `reasoning_tokens` (0 when the block is absent, object or dict), `snapshot()` exposes it, `format_tokens` appends `(N reasoning)` only when it is non-zero, and each `RunTrace.llm_requests` entry carries the per-request delta. Tests use a fake usage object. Closes open problem 16. Red `47d50d4` → green `ce17136`; **669 tests pass**. Checklist `checklists/reasoning-tokens.md` (10/10 PASS).
- **Assisted scoring mode (Task D, 2026-10-23) DONE:** `scripts/evaluate.py` takes `--assisted`; the scripted reviewer answers the one analyst question from the ground-truth scenario (benign → expected, attack → suspicious, thin data → don't know), each record is marked `assisted`, and `write_results_md` renders the assisted runs in their own "## Assisted runs" section with its own metrics — never in the headline numbers. Dry-run only; no live assisted run was made. Closes open problem 6. Red `3acc90e` → green `7b5aab9`; **676 tests pass**. Checklist `checklists/assisted-scoring.md` (11/11 PASS). All four review tasks A–D are done.
- **Candidate list from the competitor research (2026-11-13) DONE:** the research run in `~/itdr-competitor-research` read public marketing pages of Sprinto, Drata and Vanta. Only Vanta was readable (15/15 fetches, HTTP 200); Sprinto and Drata returned HTTP 403 (Cloudflare) on every page, including their own `robots.txt` and terms pages, so they gave no facts. The run's 10 sourced ideas are now a candidate list in this repo, `docs/competitor-ideas.md`: ten numbered candidates (T1–T10), each naming the Vanta feature it came from, the fetched URL, the files it would touch, its size and why it fits a read-only agent; the header says candidates, not commitments, and restates the read-only + synthetic-data rules. Every cited URL was checked against `fetch-log.txt`. `tests/test_competitor_ideas.py` (6 tests: provenance, ten in-order candidates, a Vanta URL per candidate, files + why per candidate, candidates-not-commitments, README link). Red `4410326` → green `2b24bf7`; **682 tests pass**. Checklist `checklists/competitor-ideas.md` (11/11 PASS). Joe picks; the Sprinto/Drata re-attempt is a separate decision (every HTTP path is blocked, so a different approach needs Joe's call before any fetch outside this repo).
- **Torq candidate list (torq-ideas, 2026-11-25) DONE:** Jessica read the Torq home page's "Torq AI SOC Platform" section in Chrome on 2026-11-25 (7 tabs: Triage, Manage, Investigate, Respond, Threat Hunt, Report, Context); the facts are paraphrased, no quote invented. `docs/competitor-ideas.md` now has **two sources**: the header names Vanta (2026-11-13) and Torq (2026-11-25) and still says candidates, not commitments, read-only, synthetic data. A new **"Torq candidates (2026-11-25)"** section adds six Q candidates in Joe's ranking — Q1 case memory (Triage + Context), Q2 hunt advisor + hunt run (Threat Hunt; Joe's own idea merged with Torq), Q3 group duplicate alerts (Triage), Q4 case board (Manage; after Q1), Q5 approved containment exported as commands (Respond; the agent still executes nothing, PROJECT_BRIEF C2), Q6 stakeholder summary (Report; overlaps T9) — each with its Torq tab + https://torq.io/ URL, the files it would touch, size, why it fits a read-only agent, and a "Data it needs" line. T1-T10 unchanged. `tests/test_torq_ideas.py` (7 tests). Red `a6742fe` (torq-ideas: red) → green `8e6a591`; **710 tests pass** (was 703; +7). Checklist `checklists/torq-ideas.md`. Docs + tests only; no agent code. Joe picks.
- **What's next after that:** the partner's Windows list, if one ever arrives (the self-audit above closed what we could find ourselves), then the GUI rebuild (Countersign: Layer Zero, 8 checkpoints: CP8 added the clickable nav and the Audit log page on 2026-10-21 evening) is built and click-tested; voice + batch is built and mic-tested. The 2026-10-21 full review (Joe's vault, "ITDR Full Review (2026-10-21)") found 10 items; fixes 1, 2, 4, 6, 7, 8 and 9 are built (below); 3 and 5 wait for the live re-runs. Joe picks the rest (3: one IP pool for all fixture addresses; 4: count pre-fetches and trace the guard's baseline calls; 5: measure the Adjudicator's input after the 168 h pre-fetch; 6: pillow 13 in requirements-gui.txt; 7-9: CLI ask() EOF, negation regex, doc drift). Then the live re-runs (ALERT_006 x3, ALERT_004 x3, ALERT_009, ALERT_010) once Nvidia's free endpoint is back (Joe: auto-start), then a second dream run.
- **Pi skill `finish-check` written (2026-10-23, Jessica, from runs 1 and 2 above):** `.agents/skills/finish-check/SKILL.md`, the first of five Pi skills from Jessica's methods (Joe's vault, AI Agents Class). Pi loads it with the other three project skills.
- **Newest commit when this block was written:** `8e6a591` (torq-ideas: green; before it `a6742fe`, the torq-ideas red, and `8c79316`, the real-data set + gate). No commit was made for the 2026-11-29 real-data status fix or the shortlist: the brief forbids commits this session, so both are uncommitted for Jessica's review and Joe's OK.

## What's Done

- ✅ Checkpoint 0: Project skeleton, venv, pinned dependencies, pip-audit clean, red-green TDD.
  - Commit: `f186259` (diary `5528d5e`).
  - All 7 skeleton tests pass.
- ✅ Checkpoint 0 fixes (review feedback):
  - Commit: `19ec859`.
  - **A.** Bumped `openai` from `1.63.2` → `3.26.1` (current stable on PyPI). Re-ran `pip-audit`: **No known vulnerabilities found.**
  - **C.** `test_timeout_default` now clears `TIMEOUT_SECONDS`/`ITDR_TIMEOUT` with `monkeypatch.delenv` and neutralises `dotenv.load_dotenv`, so a developer's real `.env` cannot break it. Verified with a hostile `.env` (`TIMEOUT_SECONDS=999`): both timeout tests pass.
  - **B.** Red-green commits adopted from here on (see Checkpoint 1 below).
- ✅ Checkpoint 2: Pydantic schemas + structured I/O contracts.
  - Commit: `d445d00` (diary `703d310`).
  - 17 tests in `tests/test_schemas.py`; `InvestigatorOutput` enforces `is_critical_gap` from data; `AdjudicatorOutput` validates verdict/confidence/rollback; `apply_confidence_guardrail` lives in code, not a validator.
- ✅ Checkpoint 1: Synthetic Entra ID data generator (revised per review).
  - **Red:** `9f2d832` — tests only; `pytest tests/test_data_generator.py` → **7 failed, 12 passed**.
  - **Green:** `188a293` — implementation + fixtures; **19 passed**, full suite **43 passed**.
  - Fixtures committed: `users.jsonl` (25), `sign_ins.jsonl` (109), `directory_audits.jsonl` (52), `alerts.jsonl` (5).
  - Same seed ⇒ byte-identical files (verified by SHA-256 across two runs).
  - Every user/email uses `@contoso.com`; test rejects common leaked domains.
- ✅ Checkpoint 1 fix (review feedback):
  - **Red:** `86976df` — tests only; `pytest tests/test_data_generator.py` → **1 failed, 19 passed**.
  - **Green:** `d5cdcec` — scenario-aware alert selection; **20 passed**, full suite **44 passed**.
  - `ALERT_002` (MFA fatigue) now references an actual MFA-denied sign-in; `ALERT_005` (privilege escalation) references a risky session and is `atRisk`, instead of pointing at benign baseline sign-ins.
  - Review items 1–5 (openai 3.26.1, timeout `monkeypatch.delenv`, `riskEventTypes_v2`, corrected MITRE IDs, `@contoso.com` test) were already landed in `19ec859`, `9f2d832`, and `188a293`; this fix closes the remaining alert-matching gap.
- ✅ Governance: added AGENTS.md rule 9 — after each checkpoint, stop, show evidence, and wait for Joe's go before starting the next.
- ✅ Checkpoint 0 fix: `test_venv_exists` now skips on a fresh clone (no `.venv`) instead of failing. Commit `d022092`.
- ✅ Checkpoint 3: Simulated Microsoft Graph layer.
  - **Red:** `9922656` — tests only; `pytest tests/test_sim_api.py` → **15 failed** (module missing).
  - **Green:** `1e53f2d` — **15 passed**, full suite **59 passed**.
  - `itdr_agent/fixture_store.py` loads the committed JSONL fixtures (or regenerates from seed if absent) and indexes users/sign-ins/devices.
  - `itdr_agent/sim_api.py` exposes `get_user_profile`, `get_sign_in_history`, `get_device_trust`, `get_directory_audits`, `get_risky_user_report` with Graph-shaped payloads.
  - Unknown UPN/device → `None` or `[]`, never a guess.
  - 429/500 only via explicit `injected_error="429"`/`"500"` → `SimulatedGraphError.status_code`; no randomness anywhere. `test_no_errors_without_injection` calls each endpoint 25× to prove it.
- ✅ Checkpoint 4: Investigator agent (custom ReAct loop).
  - **Red:** `47e17ec` — tests only; `pytest tests/test_investigator.py` → **14 failed** (module missing).
  - **Green:** `5121f03` — **14 passed**, full suite **73 passed**.
  - `itdr_agent/tools.py`: 5 tools (`get_user_profile`, `get_sign_in_history`, `get_device_trust`, `get_directory_audits`, `get_risky_user_report`) + `wrap_tool_output`.
  - `itdr_agent/investigator.py`: custom loop, cap `MAX_TOOL_CALLS = 8`, retry-once on `SimulatedGraphError`, then record in `data_gaps` and continue.
  - Dossier factual fields assembled from verbatim tool output; risk indicators and MITRE mapping derived deterministically in code.
  - `scripts/run_investigator_live.py`: reads `OPENROUTER_API_KEY` from `.env` only, not run in tests, not executed yet.
  - No new dependency (no smolagents) → dependency set unchanged, pip-audit still clean.
- ✅ Checkpoint 4 fix: MITRE correctness + wrapper hardening.
  - **Red:** `541047f` — tests only; `pytest tests/test_investigator.py` → **7 failed**.
  - **Green:** `2d9a680` — **21 passed**, full suite **80 passed**; fixtures regenerated (users 27, sign-ins 118, audits 52).
  - MITRE derivation is now direction- and time-aware, and every technique carries its evidence ids (`mitre_attack_evidence`).
  - Tool-data wrapper escapes `<`/`>` (`\u003c`/`\u003e`) so a record cannot close the data block.
  - Background role changes are initiated only by `ADMIN_UPNS`; scenario users are never baseline role-add targets.
- ✅ Checkpoint 4 task 8: alert allowlist + untrusted-data wrapper (review requirement).
  - **Red:** `377d586` — tests only; `pytest` → **6 failed, 106 passed** (112 tests).
  - **Green:** `5dd360d` — **112 passed**.
  - `investigator.build_alert_prompt()` filters the alert through `ALERT_FIELD_ALLOWLIST` and wraps it as `<microsoft_graph_data tool="alert" untrusted="true">` with `<`/`>` escaped, so the model sees evidence and never the answer key.
  - System prompt now says the alert **and** tool output are untrusted data.
  - Tests: no answer key in any alert prompt, alert fields only inside the wrapper, breakout probe, instruction probe, round-trip `json.loads`, and the investigator's user message equals the wrapped alert.
- ✅ Checkpoint 5: Adjudicator agent + MITRE mapping skill alignment.
  - **Pre-code:** verified free model `google/gemma-4-31b-it:free` (262,144-token context, `0`/`0` pricing) against the OpenRouter models API and page (`230b571`); no live tokens spent.
  - **Red:** `a2ed3f5` — tests only; `pytest` → **22 failed, 119 passed** (141 tests).
  - **Green:** `cdac646` — **141 passed**.
  - `itdr_agent/adjudicator.py`: single-shot structured call; the dossier is wrapped as `<microsoft_graph_data tool="dossier" untrusted="true">` with `<`/`>` escaped; parse (strips code fences) → confidence coercion → MITRE guard.
  - `invalid_mitre_claims` / `assert_mitre_claims_supported`: any technique absent from `dossier.mitre_attack_evidence` is rejected in code (`UnsupportedMitreClaimError`), never trusted.
  - MITRE alignment: `T1078.004` everywhere; `T1621` only for 3+ MFA denials in 30 minutes (1–2 → indicator only); `T1528` only when a risky sign-in precedes the consent in-window.
  - `scripts/run_adjudicator_live.py` added (manual only; not run).
  - Four tests per technique: in-window / outside-window / wrong-direction-or-benign / below-threshold.
- ✅ Checkpoint 5 fix (review): prompt guidance + faithful sample mocks.
  - **Red:** `2e6a950` — tests only; `pytest` → **5 failed, 141 passed** (146 tests).
  - **Green:** `221a907` — **146 passed**.
  - Adjudicator prompt now says `mitre_techniques_observed` lists **every** evidence-backed technique pattern, **even when the verdict is FALSE_POSITIVE** (explain the benign reason in the narrative), and shows `T#### or T####.###`, instructing the model to use the **exact IDs** from `mitre_attack_evidence` (sub-technique example `T1078.004`).
  - New `itdr_agent/samples.py` (later moved to `scripts/samples.py` in fix 2) builds deterministic, offline mocked sample reports whose narrative is composed from the real dossier, so it cannot invent evidence.
  - New `tests/test_mitre_ids.py` guard: no bare `T1078` in `itdr_agent/` or `scripts/`; fixed the stale `(T1078)` comment in `data_generator.py`.
- ✅ Checkpoint 5 fix 2 (review): samples moved to scripts, evidence-derived, verdict-specific.
  - **Red:** `01212d6` — tests only; `pytest` → **6 failed, 144 passed** (150 tests).
  - **Green:** `c6d7132` — **150 passed**.
  - `itdr_agent/samples.py` deleted; `scripts/samples.py` reads `ground_truth.jsonl` (scripts/tests only). New test asserts nothing under `itdr_agent/` references ground truth (`data_generator.py` is the producer).
  - Each benign narrative comes from that alert's own evidence: travel = same known device + the real NY→London 8.2 h leg; role add = the `HD-1042` ticket in `resultReason`; VPN = the trusted named network `Contoso Corporate VPN`.
  - Verdict-specific output: `FALSE_POSITIVE` → "no containment required; continue monitoring"; `INSUFFICIENT_DATA` → no containment steps and recommends gathering sign-ins/audits then re-adjudicating; only compromised/suspicious keep the account-disable step.
  - New tests cover all 10 alerts: every claimed technique must be in that alert's `mitre_attack_evidence`, and benign/insufficient samples never contain "disable".
- ✅ Checkpoint 5 fix 3 (review): attack "expected" wording + empty benign containment + fact test.
  - **Red:** `45ebedd` — tests only; `pytest` → **2 failed, 151 passed** (153 tests).
  - **Green:** `8e8912c` — **153 passed**.
  - `_role_note` says "expected" only for a `FALSE_POSITIVE` whose `resultReason` cites a ticket (`HD-\d+`); attack role adds read "an in-window role add".
  - `FALSE_POSITIVE` samples return `containment_steps == []`; "continue monitoring" moves to `recommended_actions`.
  - New test checks every narrative fact (cities, ISO times, device names, ticket ids, network/role names) against that alert's dossier, and "expected" only in FALSE_POSITIVE narratives.
- ✅ Checkpoint 6: Orchestration + Governance + Human Oversight (HITL).
  - **Red:** `efe5d05` — tests only; `pytest` → **12 failed, 153 passed** (165 tests).
  - **Green:** `b6d266d` — **165 passed**; pip-audit clean.
  - `itdr_agent/orchestrator.py`: anonymization gate → Investigator → critical-gap short-circuit (no LLM) → Adjudicator (coercion + MITRE guard) → one `ask_user` question if `INSUFFICIENT_DATA` or confidence < 0.7 → at most one re-adjudication → approve/edit/reject each containment step → `logs/audit.jsonl`.
  - `itdr_agent/human.py`: frozen `ask_user` contract (`cancelled` is exactly "no decision has been supplied"), `ContainmentDecision`, `ScriptedReviewer`/`CliReviewer`.
  - Analyst answers are wrapped in `<analyst_input untrusted="true">` (escaped), never inside the dossier block; the dossier gains `InvestigatorOutput.analyst_context`.
  - `python -m itdr_agent --alert-id ALERT_001` (live) and `python scripts/demo_orchestrator.py` (offline, no tokens).
  - **Review: passed.** The reviewer ran the offline demo in a clean copy; the approve/edit/reject audit lines, the analyst-input breakout probe, and the ALERT_010 short-circuit all check out.
- ✅ Checkpoint 7 fix 1 (Pi): `run_id` on every audit line (`run`, `containment_decision`, `ask_user`, `re_adjudication`, `mitre_rejection`).
  - One commit `70217a0` (tests + code together, no separate red). Red verified afterwards: the new tests run against `0bd0f18` code → **3 failed, 6 passed**; at `70217a0` they pass.
- ✅ Checkpoint 7: evaluation harness (Pi's run stopped when its own OpenRouter key hit its spending cap, 2026-10-12; finished in a separate session). Pi's uncommitted draft was replaced; see Mistakes & Lessons for its gaps.
  - **Red:** `7e847f4` — tests + a stub `evaluate.py`; `pytest tests/test_evaluate.py` → **29 failed**, rest of suite 167 passed.
  - **Green:** `22dd74d` — **30 passed** (one live-wiring test added in green; proven by mutation: switching off request counting in `_chat` makes it fail). Full suite **197 passed**; pip-audit: **No known vulnerabilities found**.
  - `scripts/evaluate.py --live` runs every alert through the **real orchestrator** (`EVAL_MODEL`, default `google/gemma-4-31b-it:free`); `--dry-run` uses offline stand-ins (no key, no network) and writes only `eval/dry_run/`. No flag → refuses (exit 2).
  - **Budget:** `RequestBudget` counts every request before it is sent (failed runs count), spaces requests 3.1 s apart (≤ 20 in any 60 s), and a run starts only if its worst case (`MAX_REQUESTS_PER_RUN = 10`: 8 tool turns + the cap/final turn + 1 Adjudicator) still fits under the daily budget (default 45 < free cap 50). OpenAI SDK retries are off (`max_retries=0`).
  - **Resume:** `eval/raw.jsonl` (one line per finished run) is the resume point; `eval/state.json` holds the UTC day + requests used. A 429, the budget, or a 401/402/403 stops the session and leaves that run pending (`eval/interruptions.jsonl`); it is retried next session. MITRE rejection, invalid JSON, timeouts, other API errors → a failed run record, never a crash.
  - **Metrics:** exact verdict accuracy (failed runs count as wrong; also shown over scored runs), majority-of-3, attack-vs-benign detection over the 8 labeled attack/benign alerts, false positives, MITRE precision/recall (n/a when nothing predicted), multi-run agreement (errors are an outcome), tokens/seconds/requests totals and means, per-alert and per-run tables, failure table (wrong verdict with the model's own notes; missing technique says Investigator vs Adjudicator; unexpected technique; errors), interrupted attempts, caveats.
  - **Review fixes (separate review pass):** red `f34b67e` (**4 failed**), green `f6cd9af` — **201 passed**. (1) 400/404 (wrong model id, unsupported `response_format`) now **stop** instead of recording 30 failed runs; (2) 5xx and connection errors **skip** the run (logged in `interruptions.jsonl`, retried next session) instead of scoring infrastructure as model failure; (3) `--alerts` limits only what runs — `results.md` and "Runs still pending" always cover all 10 alerts × 3, so a smoke test reads "1 of 30", not "all runs complete".
  - **Split between two people (2026-10-12):** red `1ffb60f` (5 failing), green `55cddaa` — **206 passed**. Each person runs their own alerts on their own free account (`--alerts ...`, partner uses `--eval-dir eval/partner`); the run prints "Your alerts: X of Y runs done". `--combine eval eval/partner` merges both into `eval/final/` (raw + results, each run tagged with its source; refuses a run that appears twice; keeps only the chosen model). Split: Joe ALERT_001, 002, 003, 006, 009; partner ALERT_004, 005, 007, 008, 010. Budget spacing is now read at run time.
  - **Dry run:** 30 runs, 207 requests (6–7 per run with the offline tool script) → **about 5 days at 45/day; worst case 8**.
- ✅ Checkpoint 7 fix 2 (Joe: "fix now", 2026-10-13, mid-evaluation): total timeout + action-claim guard.
  - **Red:** `ccb1b61` — tests only; `pytest` → **31 failed, 206 passed** (237 tests).
  - **Green:** `d0d6b15` — **237 passed**. Dry run unchanged (207 requests); offline demo unchanged; 0 action claims flagged on the canned sample reports.
  - **Total timeout enforced:** `Orchestrator(timeout_seconds=None → config.TIMEOUT_SECONDS, default 120, clock=time.monotonic)`. The Investigator checks the deadline before each model turn (`InvestigationTimeoutError`), the orchestrator before the Adjudicator and before a re-adjudication. Analyst think time (the one `ask_user`) is added back to the deadline, so a person is never timed out. Overrun → `timeout` audit line (`stage`: investigation / adjudication / re_adjudication) and `OrchestrationTimeoutError` (a `TimeoutError`, so the eval records it as a failed `timeout` run).
  - **Eval wiring bug fixed:** `make_live_runner` was passing the 90 s per-request cap as the orchestrator's total; it now passes `TIMEOUT_SECONDS` (120) via `total_timeout`.
  - **Action-claim guard (flag, never reject):** `find_action_claims` scans narrative, audit notes, recommended actions, and steps for claims that containment/remediation was executed/applied/performed/completed, or first-person "I/we disabled/reset/revoked…"; negated sentences ("No containment steps were executed") and evidence ("the sign-in was blocked", "Helpdesk reset the password") are not flagged. `apply_action_claim_guard` sets `AdjudicatorOutput.action_claims` (code-owned; a model-supplied value is replaced) and appends an audit note; the verdict is untouched. The orchestrator logs an `action_claim` audit line. System prompt: "You only recommend… never say that any step was executed… a human must approve."
  - **Mid-eval effect:** Joe's runs from 2026-10-12 (ALERT_001 x3, ALERT_002 x3) and 2026-10-13 (ALERT_003 x3, ALERT_006 x3) ran **before** this fix; ALERT_009 and any partner run after `git pull` run with it. Before the fix there was no total time cap (observed runs 26–73 s, so 120 s would not have cut any of them). The prompt rule may change wording in later runs; verdict scoring is unaffected.
- ✅ Checkpoint 7 fix 3 (Joe: "fix now 1", 2026-10-13 night, mid-evaluation): unsafe-rollback guard.
  - Found in Joe's live CLI run (ALERT_001, Nemotron): step 0's rollback said "temporarily revert the password to its previous value". You can't restore an old Entra password, and going back to the password the attacker used undoes the fix. The schema only required a non-empty rollback.
  - **Red:** `658dbb1` — tests only; `pytest` → **16 failed, 238 passed** (one new guard test, no warning on a safe rollback, passes on the old code by design).
  - **Green:** `1a83ccb` — **254 passed**. Dry run unchanged; offline demo unchanged; 0 unsafe-rollback flags on the canned sample reports.
  - `find_unsafe_rollbacks` flags a rollback that reverts/restores/reinstates/rolls back to a previous/old/original/prior password, credential, MFA setup, or authentication method (either word order); "restore the user's previous access rights" and "issue a new temporary password" are not flagged. `apply_unsafe_rollback_guard` sets `AdjudicatorOutput.unsafe_rollbacks` (step indexes; code-owned, a model value is replaced) and appends an audit note; nothing is removed and the verdict is untouched. The orchestrator logs an `unsafe_rollback` audit line, passes `warning=` to `review_step` for that step (the CLI prints `WARNING: ...`; `Reviewer.review_step` gained an optional `warning` argument), and recomputes the indexes after review. Prompt rule: never restore an old password or previous MFA setup; issue a new temporary password / re-register MFA instead.
  - **Mid-eval effect:** one more prompt sentence before ALERT_009 and the partner's runs; same note as fix 2.
- ✅ Checkpoint 1b: benign alerts, thin/unknown alerts, separate ground truth, graph-field-check.
  - **Red:** `d49281d` — tests only; `pytest` → **13 failed, 5 errors, 78 passed** (96 tests).
  - **Green:** `3e70589` — **96 passed**; fixtures regenerated (users 29, sign-ins 130, audits 53, alerts 10, ground_truth 10).
  - Three benign scenarios planted: `benign_travel` (same compliant device, no risk events), `benign_admin_role` (in-window, ticket-backed role add; investigated admin is the **target**), `benign_vpn` (known company egress IPs).
  - Added one `thin_data` alert (known user, 1–2 sign-ins, no audits, **not** a critical gap → `INSUFFICIENT_DATA`) and one `unknown` alert (UPN absent from `users.jsonl` → critical gap).
  - **Ground truth moved out of the model path:** `alerts.jsonl` is Graph-shaped only (`ALERT_FIELD_ALLOWLIST`); `scenario` / `expected_verdict` / `expected_mitre` / `is_benign` live in `data/fixtures/ground_truth.jsonl` (tests + `scripts/evaluate.py` only).
  - `benign_admin_role` keeps `expected_mitre == ["T1098.003"]`: the pattern is real, so the mapper still emits it; legitimacy is the analyst's call.
  - `tests/test_graph_fields.py` is the graph-field-check allowlist test (per resource). It caught `riskyUser.riskEventTypes_v2` — not a real `riskyUser` field — which is now removed and replaced with valid `riskyUser` fields.
  - Same seed ⇒ byte-identical for all five files (SHA-256 verified); pip-audit: **No known vulnerabilities found**.
- ✅ Checkpoint 1b fix (review): realistic baseline + physically plausible benign cases.
  - **Red:** `18a74d0` — tests only; `pytest` → **6 failed, 3 errors, 95 passed** (104 tests).
  - **Green:** `49edfdc` — **104 passed**; fixtures regenerated (users 29, sign-ins 129, audits 53, alerts 10, ground_truth 10, user_context 29).
  - Every user now has a home city, 1–2 stable devices, and a 2–3 IP set (`user_context.jsonl`); baseline sign-ins come only from those (no random city/device/IP).
  - `benign_travel` is now New York 09:05 → London 17:20 (8h15m, ~675 km/h), same known compliant device.
  - `benign_vpn` sign-ins carry the **beta** `networkLocationDetails` (`networkType: namedNetwork`, `networkNames: ["Contoso Corporate VPN"]`) on a known device.
  - Baseline audits are initiated only by `ADMIN_UPNS` and never target scenario users (the only non-admin initiator left is dave's self-consent).
  - New test `test_benign_alerts_are_physically_plausible`: whole investigation window on known devices, no consecutive leg > 900 km/h, no non-admin action on the user.
  - Same seed ⇒ byte-identical for all six files (SHA-256 verified); pip-audit: **No known vulnerabilities found**.
- ✅ Checkpoint 1b fix 2 (review): benign target is no longer shared with the privilege-escalation attack.
  - **Red:** `72418ed` — tests only; `pytest` → **2 failed, 104 passed** (106 tests). The failure named the overlap exactly: `it.admin@contoso.com initiates privilege_escalation's planted audit`.
  - **Green:** `0438e4c` — **106 passed**; fixtures regenerated (users 30, sign-ins 133, audits 53, alerts 10, ground_truth 10, user_context 30).
  - `benign_admin_role` now investigates a new ordinary user, `helpdesk.agent@contoso.com`, who is in no other scenario and is not in `ADMIN_UPNS`. The role add is initiated by `sec.admin` and cites ticket `HD-1042`; `expected_mitre` stays `["T1098.003"]`.
  - `it.admin` remains only the privilege-escalation initiator, so it no longer appears in any benign user's window.
  - New tests: `test_benign_admin_role_target_is_an_ordinary_unique_user` and `test_no_cross_scenario_contamination` (no scenario user is initiator or target of another scenario's planted audit).
  - Same seed ⇒ byte-identical for all six files (SHA-256 verified); pip-audit: **No known vulnerabilities found**.
- ✅ Output-token cap (2026-10-14, Joe's go):
  - **Why:** no call set `max_tokens`, so OpenRouter reserves the model's whole context (~234k tokens) per request. Free models cost $0 so it never showed, but any key with credits or a spending limit gets 402 before the model runs (same error Pi hit on Kimi K2.6).
  - **Red:** `8642520` — `tests/test_max_tokens.py`, **3 failed**. Parses (never imports) the 4 live-call files and requires every `chat.completions.create` to pass `max_tokens=config.MAX_OUTPUT_TOKENS` (exactly 5 calls), plus a fake-client check on `evaluate._chat`.
  - **Green:** `7fefa50` — `config.MAX_OUTPUT_TOKENS = 8192` on all 5 calls; **293 passed**.
  - OpenRouter key replaced in `.env` the same day (value never written anywhere else; Joe to rotate it since it was pasted in a chat).
- ✅ Guard counts its own baseline (problem #34, 2026-10-18, Joe: "fix it"): red `dd730bd` (6 failed) → green `8e5db38` (393 passed).
  - **Why:** the after-fix re-run of ALERT_008 (benign VPN) came back INSUFFICIENT_DATA 0.92: the model said FALSE_POSITIVE, but the guard counted only the dossier's 2 sign-ins. The user has 6 in 7 days; the model's `hours` window (the 24 h default returns 2) decided whether the guard fired. The #33 note above ("fires only on ALERT_009 in this data") was wrong.
  - **Fix:** `adjudicator.fetch_baseline(upn)` counts sign-ins and directory audits over `BASELINE_HOURS = 168` through the Graph layer; the guard uses the larger of that and the dossier. `Adjudicator(llm)` does this by default (`baseline=None` turns it off). `AdjudicatorOutput.baseline_sign_ins` / `baseline_directory_audits` are code-only (always overwritten) and feed the `thin_evidence` audit line. Over 7 days only ALERT_009 (2 sign-ins) is thin; every other alert has 5+. No new dependencies.
  - **After-fix eval complete (1 run per alert):** the pre-fix ALERT_008 row moved to `eval/after-fix/raw-pre-fix-34.jsonl`; re-run → FALSE_POSITIVE 0.92, no guard hit. `eval/after-fix`: 10/10, exact 100%, 0 FP, MITRE P/R 100%. The other 9 rows ran before `8e5db38`, but the guard only acts on FALSE_POSITIVE and ALERT_006/007 have enough history, so none would change.
- ✅ Prompt rule removed (problem #33, 2026-10-16, Joe agreed): red `d96de9f` → green `972ee9a` (387 passed). The after-fix eval showed the "Missing evidence is not evidence of benign activity" prompt line made the model answer INSUFFICIENT_DATA 0.55 on ALERT_006 and ALERT_008 (benign, real history; FALSE_POSITIVE 3/3 before). The code guard (`apply_thin_evidence_guard`, fewer than 3 sign-ins and no audits) fires only on ALERT_009 in this data and caught its FALSE_POSITIVE alone, so it stays as the only thin-data check. `test_prompt_says_missing_evidence_is_not_benign` became `test_prompt_leaves_thin_data_to_the_code_guard`. ALERT_006/008/009 after-fix numbers were measured with the rule; see open problem 19.
- ✅ Edit can change the rollback (problem #32, 2026-10-16, Joe: "go ahead"): red `1b3fab2` (8 failed) → green `2606755` (387 passed). `ContainmentDecision.edited_rollback`; Edit takes a new step and/or a new rollback (blank keeps each; changing neither is an error / re-asks in the CLI); the edited rollback is re-checked (`is_unsafe_rollback`) and stays flagged if still unsafe; audit adds `final_rollback` + `final_unsafe_rollback`; GUI has a "New rollback" box; warning now says "Edit the rollback before approving, or reject the step." Two CLI tests got one extra input (the rollback prompt): `test_cli_reviewer_valid_edit`, `test_cli_reviewer_blank_edit_text_asks_again`.
- ✅ Audit line records the rollback (problem #31, 2026-10-16, Joe: "go ahead"): red `02812a4` → green `9049423` (379 passed). Each `containment_decision` line now has `rollback` and `unsafe_rollback`. Only one rollback field: Edit changes the step text and keeps the original rollback, so the rollback cannot differ (see open problem 18).
- ✅ One default model (problems #11 + #30, 2026-10-16, Joe: "yes"):
  - **Why:** the GUI and CLI still defaulted to Gemma 4 31B; Joe's first live GUI test hit Gemma's upstream 429 again. The eval has used Nemotron since 2026-10-12.
  - **Red:** `49fb1c3` (7 failed) → **Green:** `f7a0c62` (378 passed). `adjudicator.DEFAULT_MODEL` = `nvidia/nemotron-3-super-120b-a12b:free`; `evaluate.EVAL_DEFAULT_MODEL` imports it; `run_investigator_live.pick_model()` = OPENROUTER_MODEL → EVAL_MODEL → default (no longer refuses to run); `.env.example` has `EVAL_MODEL=…`; README updated. EVAL_MODEL still overrides everywhere.
- ✅ Verdict box in Joe's ticket format (2026-10-16, Joe: "approve"):
  - **Why:** Joe wanted the pre-decision box to keep the model's narrative and add his incident-note format plus a short summary on top.
  - **Red:** `9bdc723` (9 failed, 360 passed) → **Green:** `e8a5c6e` (369 passed).
  - `summary.found` (alert risk detections + techniques the evidence proved, so MFA fatigue no longer reads "Sign-in flagged with no risk detection"), `what_happened` (one code-built sentence: sign-in counts, alerted sign-in, techniques found, conclusion), `ticket_lines` (Alert / What / User / Analysis / Action, Action marked "Proposed" before review). The GUI box shows: What happened → verdict + narrative (unchanged) → MITRE evidence → ticket. The final incident note uses the found What when a dossier exists. No IP (Joe, 2026-10-14) and no answer key, both tested.
  - **Moved (Joe: "move this to the top right below" the alert line):** red `015db23` → green `b6e7aba` (371 passed). "What happened" now sits right below the alert line on the question, review, and report screens, once; the page waits for the run's status first so an instantly finished run still shows it.
- ✅ Thin-evidence guard (problem #14) + investigator token cut (2026-10-16, Joe: "go ahead"):
  - **Fix 1 (#14):** red `d068a4a` (6 failed, 347 passed) → green `d12a110` (353 passed). `MIN_BASELINE_SIGN_INS = 3`; `is_thin_evidence` = fewer than 3 sign-ins AND no directory audits; `apply_thin_evidence_guard` turns a FALSE_POSITIVE on thin evidence into INSUFFICIENT_DATA (sets `thin_evidence`, audit note, `thin_evidence` audit line), which triggers the one analyst question; skipped once an analyst has answered. Prompt rule: "Missing evidence is not evidence of benign activity." In the fixtures only ALERT_009 is thin (ALERT_004 has an audit; ALERT_010 short-circuits). `test_show_report_not_called_when_there_is_nothing_to_review` given 3 sign-ins (its 1-sign-in dossier is now thin; intent unchanged).
  - **Fix 2 (token cut):** red `695c8f0` (6 failed) → green `b6d5a5a` (360 passed). `summarize_tool_result`: the Investigator's model gets a sign-in summary (count, first/last, device ids, countries, IPs, apps, failures, risk events/levels) instead of raw records; the dossier and the Adjudicator still get every raw record. `wrap_tool_output` uses compact JSON separators. pip-audit: no known vulnerabilities.
  - **offline prompt size** (fixed 6-call tool sequence per alert, ~4 chars/token): average input ~8,515 → ~5,400 tokens per alert (-37%); ALERT_002 15,619 → 6,986 (-55%). Estimate only; the after-fix eval measures the real numbers.
  - **Next:** after-fix eval in `eval/after-fix/` (all 10 alerts x1 + ALERT_009 x3 = 12 runs), separate from the locked final eval.
- ✅ Token counter (2026-10-16, Joe: "i want to add a token counter ... so we know how much token is being spent"; CLI + GUI + audit log):
  - **Why:** only `scripts/evaluate.py` counted tokens; a normal CLI or GUI run spent tokens with no record.
  - **Red:** `bf41698` — `tests/test_token_meter.py`, **11 failed, 336 passed**.
  - **Green:** `3f9bf8a` — new `itdr_agent/usage.py` (`TokenMeter`, `format_tokens`); both OpenRouter wrappers record each reply's `usage` (before parsing, so a bad reply still counts); `Orchestrator(token_meter=...)` resets it per run and writes `tokens_in`, `tokens_out`, `llm_requests`, `requests_without_usage` into the `run` and `timeout` audit lines (null when no meter, never a fake 0); `OrchestrationResult.tokens`; CLI prints `Tokens: … in / … out across N model calls`; GUI report shows the same line (offline mocks → "no model calls"). **347 passed.** The eval harness keeps its own counter; finished eval numbers unchanged.
  - **Live check:** CLI on ALERT_002 (Nemotron free) → COMPROMISED; printed `Tokens: 12,727 in / 2,168 out across 6 model calls`, and the audit `run` line matched exactly.
- ✅ Problem #22: CLI reviewer approved by default (2026-10-14).
  - **Why:** `CliReviewer.review_step` returned `approve` for anything that was not exactly `edit`/`reject`, so a blank line or a typo approved a containment step with no human decision.
  - **Red:** `30d2503` — 8 new cases in `tests/test_human.py`; `pytest` → **5 failed, 296 passed** (301 tests).
  - **Green:** `2d56034` — **301 passed**.
  - `CliReviewer.review_step` now accepts only `approve` / `edit` / `reject` (case- and space-insensitive). Anything else, including blank, prints `Please type approve, edit, or reject.` and re-asks; a blank edited step re-asks too. `EOFError` raises `ReviewAbortedError(RuntimeError, EOFError)` (never an approve) and stops the run.
  - `ScriptedReviewer` and the GUI reviewer (`gui_run.py`) are unchanged.

- ✅ GUI batch 1 (2026-10-14; built by Pi, reviewed by Jessica; spec in the vault's GUI UX audit #1, #10, #11):
  - **Alert summaries** (`itdr_agent/summary.py`, pure, allowlisted fields only, no IPs, no answer key): red `3395db6` / green `9ab4e11`. `what`, `stage` (Attempted / Blocked / Successful; never Compromised before a verdict), `severity` bars, `short_summary`, `incident_note` in Joe's What / User / Analysis / Conclusion / Action layout.
  - **Verdict before decisions:** red `4b52e3e` / green `fa37ffe`. Orchestrator calls an optional `reviewer.show_report(report, dossier)` before the question and before the first containment step (refreshed after re-adjudication); `GuiRun` and `CliReviewer` implement it, `ScriptedReviewer` doesn't, so the eval path is unchanged.
  - **Incident queue home:** red `ecbf6b4` / green `bd1416c` (Pi wrote it; its session stopped on OpenRouter credits before committing; Jessica committed it unchanged after review). Table of all alerts with search, severity/status filters, row select, status (Not started / Waiting on you / Closed: VERDICT), Back to queue.
  - **Fix found in review:** `SUSPICIOUS` had no conclusion line. Red `3331ca2` / green `71143b7` (+ a test that every `Verdict` has one). **336 passed.**
  - Review: frozen eval files 0-line diff, `ScriptedReviewer` byte-identical; 0 IP / answer-key leaks across all 10 alerts x 4 verdicts; offline Chrome click-through (queue → search → open → verdict above step → approve → incident note → Closed).
  - Open: Back to queue while a run waits on the analyst drops that run (thread stays blocked, status stuck at "Waiting on you").
- ✅ Skill doc sync (2026-10-20, Joe: "one fix only"): `.agents/skills/untrusted-data-wrapping/SKILL.md` rule 1 now reads "replace `<` with `\u003c` and `>` with `\u003e`" — the escape codes had been lost (it read "replace `<` with `<` and `>` with `>`"). Matches `itdr_agent/tools.py` (`wrap_tool_output`, `wrap_analyst_input`). Doc only; no code or tests changed. Commit `b0eabad`.
- ✅ Progress checker (2026-10-20, Dream Run 1 item 3): `scripts/check_progress.py` exits 1 and prints the 7-char hash of any commit newer than the `d33eb1e` baseline that is missing from PROGRESS.md; HEAD is skipped (a commit cannot contain its own hash) and older commits are not checked (their hashes live in the frozen pre-move repo). 5 new tests (`tests/test_check_progress.py`) run against a temp git repo. Red `1145502`, green `f791472`. AGENTS.md rule 10 now says to run it before calling a task done.
- ✅ Per-run trace logging (2026-10-20, Dream Run 1 item 4): every run writes `runs/<run_id>.json` beside its audit log — the ordered tool calls (name, arguments, rows), every LLM request (stage, tokens in/out, seconds), the full dossier, the full report (narrative, steps, rollbacks), and the analyst's answers. The `run` audit line now carries `model`, `mode` (`live`/`mock`/`offline`, plus `+dirty` when tracked files differ from HEAD) and `trace_path`; mock/offline runs write `audit-mock.jsonl` instead of `audit.jsonl`; the eval passes its token meter into the orchestrator, so eval audit lines are no longer `tokens: null`. Traces are gitignored like the audit log. Red `315158b`, green `782ef36`; 11 new tests (`tests/test_trace.py`).
- ✅ Trace follow-up (2026-10-20, before push): the `run` line now carries a `commit` field (git short hash, `+dirty` when tracked files differ from HEAD) and `mode` stays plain; the trace is written on failed runs too (try/finally) with an `error` field (exception class); a tool that raises records `"error": <exception class>` instead of rows 0; `mode` defaults to `unknown`, not `live`. Red `24037a4`, green `bebb40d`; 4 net new tests (15 in `tests/test_trace.py`).
- ✅ Code pre-fetch (2026-10-20, Dream Run 1 items 5-6): `Investigator.investigate()` now calls `get_user_profile`, `get_sign_in_history` and `get_directory_audits` (hours = `BASELINE_HOURS` = 168) in code before the ReAct loop, merges them into the dossier, and feeds them to the model as wrapped untrusted tool results; the trace records them like any tool call, and they do not count toward `MAX_TOOL_CALLS` (the model still gets its own 8 and may re-call a tool with a different window). A missing profile or zero sign-ins returns the dossier with zero model calls (ALERT_010); a `SimulatedGraphError` still retries once per pre-fetch. Red `9b66b7a`, green `897d966`.
- ✅ Analyst question by trigger (2026-10-20, Dream Run 1 items 7-8): `AdjudicatorOutput` gains code-only `model_verdict`/`model_confidence`, set by `apply_thin_evidence_guard` when it flips a FALSE_POSITIVE; the analyst question is built by code from a trigger — `thin_evidence` ("<upn> has only N sign-ins in the last 7 days. Is a sign-in from <city>, <country> on <date> normal for this user?"), `new_country` ("Is <upn> traveling in <country>, or expected to sign in from there?"), else the verdict and confidence + "What context would help?" — never by the LLM; the `ask_user` audit line records the `trigger`; the verdict box and CLI show "Model said FALSE_POSITIVE (0.92). Changed to INSUFFICIENT_DATA because only 2 sign-ins in the last 7 days." instead of a bare "INSUFFICIENT_DATA 0.92". Red `3d64faa`, green `8866e41`; 6 new tests (`tests/test_analyst_question.py`).
- ✅ No containment on benign/unknown verdicts (2026-10-20, Dream Run 1 item 9; built by Jessica): `apply_no_containment_guard` runs after the thin-evidence guard and moves every containment step on a FALSE_POSITIVE or INSUFFICIENT_DATA verdict into recommended actions ("Optional, analyst's call: <step> (undo: <rollback>)"), sets code-only `moved_containment_steps`, adds an audit note, and the orchestrator logs a `containment_moved` audit line. Nothing reaches approve/edit/reject on those verdicts. Red `c90e377` (5 failed, 1 passed) → green `52713c3`; full suite **428 passed**.
- ✅ Rollback-warning fatigue (2026-10-20, Dream Run 1 item 10; built by Jessica): the unsafe-rollback guard flagged all 5 after-fix COMPROMISED runs. Likely cause, reproduced offline: the prompt says "never restore an old password" and the model echoes it ("do not restore the previous password"), which matched. (1) `is_unsafe_rollback` skips a match negated within 3 words before its verb ("Without verifying, restore..." stays unsafe). (2) `apply_standard_rollbacks`: a password-reset, MFA re-register or session-revoke step whose rollback is still unsafe gets code's safe rollback (`STANDARD_ROLLBACKS`); the model's text stays in the audit note, `standard_rollbacks` records the indexes, and the orchestrator logs a `standard_rollback` line. Unknown steps keep the analyst warning; warning-path tests now use "Lock the account". Red `950ef7d` → green `0d75c9c`; full suite **445 passed**.
- ✅ Voice + batch step 1 (2026-10-21, Joe: "I want it to be named countersign: Layer zero"): the GUI's page title and sidebar say **Countersign: Layer Zero**; repo, README title and code names unchanged. Red `b6cadfe` test in `tests/test_app.py` → green `9dd783a` (with step 2).
- ✅ Voice + batch step 2 (2026-10-21; the "Back to queue drops a waiting run" bug from GUI batch 1): runs live in `st.session_state["runs"]` keyed by alert id and the page shows `st.session_state["open"]`; Back to queue only clears the pointer, so a run parked on a question or a step keeps waiting on its thread; the queue derives each row's status from the live run (`_status_of`: Queued / Running / Waiting on you / Closed: VERDICT / Closed: ERROR); a row is reopened with **Open selected** (a button, since the table is multi-select now; the selection is remembered at draw time because a callback runs before the next draw); per-step widget keys are cleared on every switch so two waiting runs never share typed text. Red `b6cadfe` tests (3 failed) → green `9dd783a`; 471 passed.
- ✅ Voice + batch step 3 (2026-10-21): `gui_run.BatchRunner` runs a list of `GuiRun`s one at a time on its own thread, starting the next as soon as the current one leaves `running` (parked, done or failed), so one alert investigates at a time and several can wait on the analyst; the queue gets **Run selected (n)** / **Run all (N)**, Queued/Running statuses, a 2 s refresh while a batch runs, and a cost line before a live batch (`6-10 requests per alert of 50 a day`, a warning when it may not fit). Red `34a48cd` tests (6 failed) → green `a611165`; 477 passed.
- ✅ Wake word changed to "z" (2026-10-21, Joe: "lets change the wake word to z instead of zero i think it gets confused on it being a number"): `voice.WAKE_WORD = "z"`, `WAKE_SPELLINGS = {"z", "zee", "zed"}` (checked on the local Whisper server: a spoken z comes back as "Z", "Zee" or "Zed"); "zero" no longer wakes it. Hint text, read-back prompt, README table and tests updated (`f3a1eb3`). Follow-up `7fcf711`: two test strings the rename had missed, plus verb-stem matching, because the synthetic check (macOS `say` → whisper-server) came back "Z Approved Step 1." for "z approve step one"; `parse_command` now matches run / open / show / approv / reject / edit / chang as word stems. Synthetic leftovers that only a real voice can settle: "z run all" came back "Zee Ranal" and "z open alert three" came back "ZOpenAlert 3" from the TTS voice.
- ✅ Voice + batch step 4 (2026-10-21, Joe: "to voice activate it call it zero", changed to "z" the same day): `itdr_agent/voice.py`: `WAKE_WORD = "zero"`, `parse_command()` (code grammar: run all, run 3 and 6, open alert 6, approve/reject/edit with an optional step, skip, back, yes/no, and the three answers to the question mapped onto `human.ANALYST_OPTIONS`), `transcribe()` (multipart POST to the local whisper.cpp server, `WHISPER_URL`, default `127.0.0.1:2022/v1/audio/transcriptions`, raises `VoiceError`), `server_reachable()`. `app.py`: a Voice command panel on every page (`st.audio_input` + a typed box that takes the same path), `_process_voice_text()` runs first on every draw, approve/reject/edit are read back ("Approve step 1 on ALERT_001?") and need "zero yes" or the Yes button; a step number that isn't the one on screen does nothing; the sidebar shows whether the Whisper server is reachable with the launch line. Red `1ce4be1` (40 failed, 10 errors) → green `03daa8e`; 50 tests in `tests/test_voice.py`; full suite **527 passed**. Not done yet: the real mic run with Joe.
- ✅ GUI rebuild: Countersign: Layer Zero (2026-10-21, Joe: "lets start now"; plan and screenshot log in Joe's vault, "ITDR — GUI UX Audit", Rebuild plan / Rebuild log). Seven checkpoints, red then green each, offline AppTests plus a Playwright screenshot per checkpoint against the approved canvas; model text stays `st.text`, every value in our own markup is escaped, no IP is ever shown.
  - GUI rebuild checkpoint 1, look: `.streamlit/config.toml` theme (dark, Night `#0B0F14`, Panel `#121821`, Signal `#F5A524` primary, Text `#E6EDF3`, IBM Plex Sans + Mono), header strip with the mark, "Countersign" + "LAYER ZERO", nav and mode pill. Red `dbba44f` → green `16941d5`.
  - GUI rebuild checkpoint 2, cards: `summary.alert_line`, `technique_card`, `blast_radius`, `TECHNIQUE_NAMES`; the run page opens with the alert chip line, a code-built headline and the Verdict / Technique / Blast radius / Status cards. Red `6e14bda` → green `d5f0079` + `390efb1`.
  - GUI rebuild checkpoint 3, evidence tree: `summary.evidence_tree` (USER → BASELINE → BURST within 1 h of the alert → rows lit by their technique evidence → AUDITS) with a "Replay to" scrubber. Red `d95b63f` → green `d180d88`.
  - GUI rebuild checkpoint 4, agent activity: `summary.describe_tool_result`, `GuiRun` records a plain summary per tool call, the feed replaces the raw tool-call list. Red `fac6145` → green `20719ec`.
  - GUI rebuild checkpoint 5, countersign panel: `GuiRun.decisions`, every step listed with the active one, Step k of N, edit/reject boxes in an expander, narrative + ticket panel. Red `d62fd57` → green `78ad3fe` + `75782e7`.
  - GUI rebuild checkpoint 6, queue: panel header, one filter row, severity/status colored through a pandas Styler, grouped buttons. Red `b6e619c` → green `9150e67` + `cfd8e79` + `b511867`.
  - GUI rebuild checkpoint 7, report: `summary.evidence_detail` (time · app · place · device · id, time order), report as panels, dossier and audit trail behind expanders, the alert with cards before a run, short Open label; README describes the GUI. Red `be0d725` → green `a045db5` + `455e71d`. Full suite **591 passed**; Chrome click-through of ALERT_001 offline passed end to end.
  - GUI rebuild checkpoint 8, clickable nav + Audit log page (2026-10-21 evening, Joe: "build it"): the three header chips are Streamlit buttons (a link would reload the page and drop every run in session state), the current page's chip filled; Queue → home, Investigation → the open run or the last one opened, Audit log → a new page that reads `logs/audit.jsonl` (live) and `audit-mock.jsonl` (offline) into one dark table (time, run, alert, event, verdict or decision, source), multiselect filters by alert and event, an "Audit log for this run" button on the closed report ("All runs" clears it), raw JSON behind an expander as a code block, corrupt lines counted and skipped. Red `8a7f96f` (6 failing AppTest tests) → green `a88c055`; one older header test now checks the buttons; **597 tests pass**. Screenshot of the page with the real 74 lines in Joe's vault (`ITDR GUI Rebuild Shots/cp8-audit-log.png`).
  - Three Opus fixes (2026-10-23, Joe: "yes"): tolerant JSON parse + JSON-only nudge on retry (`tests/test_bad_reply.py`, 4 more tests with the real ALERT_003/009 replies; `72993bf` → `ed690c7`); in-place batch progress line, no full rerun per poll (`tests/test_app.py` batch_progress, 3 tests; `ebc463e` → `e7dee65`); voice `run_level` + `run_checked` (`tests/test_voice.py`, 11 more tests; `0b0b944` → `7e09eb3`). **628 tests pass.**
  - Opus live test and bad-reply retry (2026-10-23, Joe: "yess"): `tests/test_bad_reply.py` (6 tests: investigator retries a non-JSON reply once, an empty or filtered reply counts as bad, `BadReplyError` carries the finish reason and a sample after two failures; adjudicator accepts fenced JSON without a retry and raises after two non-JSON replies; the trace keeps the error message). `__main__.py`: `BadReplyError`, `_json_text`, `_bad_reply`, both wrappers loop twice; `trace.py`: `record_error` stores class + message capped at 600 chars. Two older tests updated to the new contract (trace error startswith, meter counts both attempts). Red `95565c2` → green `6fc286a`; **610 tests pass**.
  - Every model reply logged in the run trace (2026-10-23, Joe): `tests/test_trace.py` (2 tests: `llm_replies` starts empty and caps the sample at 300 chars; the written run JSON carries every entry) and `tests/test_bad_reply.py` (5 tests: a successful call records one entry, a two-attempt call records two, the adjudicator records under `adjudication`, the sample never exceeds 300 chars, and an orchestrator run writes every reply to `runs/<id>.json`). `trace.py`: `record_llm_reply` + `llm_replies` in `to_dict`. `__main__.py`: both OpenRouter wrappers take an optional `on_reply` and call it with `(stage, finish_reason, sample)` after every attempt; `orchestrator.py`: `_wire_llm_reply_hook` points `investigator.llm` / `adjudicator.llm` at the trace (test LLMs have no hook and are skipped). Red `ad052db` → green `d278a4d`; **635 tests pass**. Checklist `checklists/reply-log.md` (8/8 PASS).
  - Windows-compatibility pass (2026-10-23, Joe: "do itdr first thing in the am"; partner's Windows report 2026-10-22): `tests/test_windows_compat.py` (6 tests: `.gitattributes` forces LF, an AST check that every text write in the package and scripts passes `newline="\n"`, fixtures regenerate with no `\r`, the CLI reconfigures stdout to UTF-8, README has the Windows venv and `whisper-server.exe` lines, the workflow runs on `windows-latest` with no secret). Red `d6d753b` → green `079c2a0`; **603 tests pass**. CI: `.github/workflows/tests.yml`, matrix windows-latest + ubuntu-latest, Python 3.14, full history for `check_progress.py`, a CRLF scan after checkout.
  - Windows self-audit, second pass (2026-10-23, Joe: "can we just do it ourselves"): `tests/test_windows_compat.py` (1 test: every `subprocess.run/Popen/check_output/check_call` in the package, `scripts/` and `app.py` that reads text passes `encoding='utf-8'`; expects the 3 known git calls). `itdr_agent/orchestrator.py` (`_tree_is_dirty`, `_git_short_hash`) and `scripts/check_progress.py` (`_git`) now decode as UTF-8 with `errors='replace'` instead of the Windows ANSI codepage. Red `0055331` → green `029611c`; **636 tests pass**. (The Windows CI crash was a stdout `UnicodeEncodeError` on `→`; corrected in fix 1, not by this decode change.)
  - Eval provenance and README truth pass (2026-10-23): `tests/test_evaluate.py` (1 test: every finished record's `commit` is a short hash). `scripts/evaluate.py`: `commit = _git_short_hash()` once per session, added to the per-run `base` dict, so scored, failure, and interruption rows all carry it; `--combine` copies it. README: "550 tests" → 637 and a provenance bullet under "How we evaluated it". Open problem #17 closed. Red `d1005be` → green `39d61a2`; **637 tests pass**.
  - One-command re-run (2026-10-23): `tests/test_rerun.py` (10 tests: the plan and its 8 runs, `group_plan`, `build_plan` defaults/overrides, a `--dry-run` writing exactly the planned counts, `--alerts`/`--runs` override, refuse without a mode, live without a key, unknown alert). `scripts/rerun.py`: plan + grouping + per-group `run_evaluation` calls sharing one `eval/rerun/` budget/state, then a per-run verdict table vs ground truth. README documents the two commands. Dry-run: 8 of 8 match. Red `7644fe6` → green `6005d28`; **647 tests pass**.
  - Finish-check rule (2026-10-23, `c9f13d8`, copied from Joe's skill): `scripts/finish_check.py` verifies a task's `checklists/<task>.md`, failing any unticked step or missing/empty output (`checklists/README.md`). `checklists/reply-log.md` (8/8, the reply-log task) and `checklists/rerun.md` (8/8) backfilled; both PASS.
  - Five fixes from Jessica's review (2026-10-23): `tests/test_windows_compat.py` (1 test: `check_progress.py` reconfigures stdout to UTF-8) and `tests/test_evaluate.py` (the subset report test now expects "1 of 1" and a scoped alerts line; 2 dirty-tree stamp tests; the commit regex allows `+dirty`). `scripts/check_progress.py`: stdout UTF-8 guard. `scripts/evaluate.py`: subset `in_scope`/`report_runs`, and `commit += "+dirty"` when `_tree_is_dirty()`. `.gitignore`: only `eval/**/dry_run/` (corrected 2026-10-23, Jessica's review: `eval/rerun/` evidence stays committable; Jessica's skill commit `efd6601`).
  - Jessica's skill commit `efd6601`: `pi-skill: finish-check SKILL.md written from the two real runs (checklist first, pre-work FAIL, tick on evidence, PASS is presence not truth)`, on top of `4c1ecc5`. Removed `eval/rerun/results.md` and `interruptions.jsonl`. Red `7a3475b` → green `89616da`; **650 tests pass**.
  - Test-cases table (Task A, 2026-10-23): `scripts/test_cases_table.py` (row per alert: scenario, expected verdict, per-run verdict + confidence, MITRE expected vs observed, one note per miss); `tests/test_test_cases_table.py` (10 tests: row order, per-run cells, MITRE columns, verdict note, MITRE-only note, no-miss dash, determinism, run sorting, `main` writes the file, the committed file is a fresh render); `docs/test-cases.md` generated and committed; README links it; the windows-compat write registry counts the new write. Red `fe5cdb0` → green `f91d4e5`; **660 tests pass**.
  - Workflow diagram (Task B, 2026-10-23): `PROJECT_BRIEF.md` section 5 gains a Mermaid flowchart in the brief's order (Alert, Pre-fetch (code), Investigator tool loop, Dossier, Adjudicator, Guards: confidence/thin evidence/MITRE evidence, Analyst question if needed, Containment review: approve/edit/reject, Audit log); the existing flow line and step table are untouched. `tests/test_project_brief.py` (3 tests: the mermaid block exists and is a flowchart, it names every stage, the stages keep the brief's order). Red `d926504` → green `70afcdc`; **663 tests pass**.
  - Reasoning tokens in the meter (Task C, 2026-10-23): `itdr_agent/usage.py` counts `completion_tokens_details.reasoning_tokens` (object or dict, 0 when absent), adds `reasoning_tokens` to `snapshot()`, and `format_tokens` shows `(N reasoning)` only when non-zero; `itdr_agent/trace.py` puts the per-request reasoning delta into `llm_requests`. `tests/test_token_meter.py` (5 new tests plus the snapshot-dict update) and `tests/test_trace.py` (1 test). Open problem 16 closed. Red `47d50d4` → green `ce17136`; **669 tests pass**.
  - Assisted scoring mode (Task D, 2026-10-23): `scripts/evaluate.py` gains `assisted_choice` / `assisted_answer` / `make_assisted_eval_reviewer` / `_eval_reviewer`, `--assisted`, an `assisted` flag on every record (resume key includes it), and `write_results_md` splits the records into unassisted (headline) and assisted (its own `## Assisted runs` section with metrics and per-alert rows). `tests/test_evaluate.py` (7 tests: the mapping for each verdict and across the real ground truth, the reviewer answers and still approves steps, records are marked true/false, the two row sets stay separate, and a dry-run writes the section). Open problem 6 closed. Red `3acc90e` → green `7b5aab9`; **676 tests pass**. Dry-run assisted report verified offline.
- ✅ Review fix 4 (2026-10-21, full review finding 4; Joe: "yes"): the `run` audit line's `tool_calls` excluded the 3 code pre-fetches (ALERT_010 logged 0 while 3 Graph calls ran) and the thin-evidence guard's 2 lookups bypassed the trace. Now `Investigator.prefetch_calls` counts pre-fetches and their retries, `Adjudicator.baseline_calls` counts the guard's lookups (reset per run), both go on the run line as `prefetch_calls` / `baseline_calls` next to the model's `tool_calls`, and the trace records the lookups as `baseline:get_sign_in_history` / `baseline:get_directory_audits` with the counts as rows. Red `497d308` → green `6ff0242`.
- ✅ Review fix 8 (2026-10-21, full review finding 8; Joe: "yes"): the unsafe-rollback negation check only looked 3 words before the verb, so "Do not, under any circumstances, restore the old password" and "Restore access but never the previous password" were flagged. A plain negation anywhere earlier in the clause, or inside the matched phrase, now makes it safe; "without" keeps the 3-word window ("Without verifying, restore the old password" stays unsafe). Red `497d308` → green `6ff0242`; full suite **550 passed**.
- ✅ Review fix 9 (2026-10-21, full review finding 9; docs only, `521e241`): PROJECT_BRIEF's status line said "in progress, 12 of 30 runs" (now "complete", final numbers); the brief and README said "up to 8 calls" (now 3 code pre-fetches + up to 8 model calls + the guard's 2 lookups); README's architecture diagram and guardrails list now carry the pre-fetch, the thin-evidence, no-containment, standard-rollback and IP-range guards, the code-built analyst question and voice review; README test count 550; PROGRESS open problem 14 deleted (fixed by the pre-fetch); PLAIN_ENGLISH says 25 minutes, matching the data.
- ✅ Review fix 6 (2026-10-21, full review finding 6; Joe: "yes"): `pip-audit -r requirements-gui.txt` reports 6 advisories on pillow 12.3.0 (fixed in 13.0.0; it was 5 in the morning review, a sixth was published the same day), but every streamlit release through 1.66.0 (2026-10-14) requires `pillow<13`, so 13 cannot be installed. Done instead: pillow pinned at 12.3.0 in `requirements-gui.txt` with the advisory ids and the reason; README audits both files and states the accepted risk (localhost-only GUI, no image handling); `tests/test_skeleton.py` trips the day streamlit allows pillow 13 so the pin gets bumped. Red `79a29cf` → green `73ac9c1`.
- ✅ Review fix 7 (2026-10-21, full review finding 7; Joe: "yes"): `CliReviewer.ask()` now raises `ReviewAbortedError` on end of input (it was a raw traceback); the orchestrator writes an `aborted` audit line (run id, alert, error, tokens) before re-raising; `python -m itdr_agent` prints "Review aborted: ..." and exits 3. Closes the #22 leftover. Red `79a29cf` → green `73ac9c1`; full suite **539 passed**.
- ✅ Review fix 1 (2026-10-21, full review finding 1; built by Jessica, Joe: "yes"): **"I don't know" switched the thin-evidence guard off.** `apply_thin_evidence_guard` skipped itself once any analyst answer had `status == "answered"`, and the question's third option is "I don't know", so ALERT_009 ended FALSE_POSITIVE 0.92 after that answer (confirmed offline before the fix). Now `human.supplies_context()` decides: only the "expected/benign" option or typed context counts; "I don't know" (picked or typed), "suspicious/malicious" and a cancel keep the guard on, so the verdict stays INSUFFICIENT_DATA with "Model said FALSE_POSITIVE (0.92)" shown. The three option labels live in `human.ANALYST_OPTIONS` and the orchestrator builds the question from them. Red `27f146f` (5 failed) → green `c2cb84b`; 6 new tests in `tests/test_thin_evidence.py`.
- ✅ Review fix 2 (2026-10-21, full review finding 2; built by Jessica, Joe: "yes"): **a step moved off a benign verdict kept its unsafe undo, unflagged.** `apply_no_containment_guard` ran before the rollback guards, so "Reset the password / Revert the password to its previous value" on a FALSE_POSITIVE landed in recommended actions as a plain undo (confirmed offline). Now `apply_standard_rollbacks` runs before the move (a known one-way step carries the safe undo into the moved text), any undo still unsafe gets `MOVED_UNSAFE_SUFFIX` in the action text plus an audit note, the code-only `AdjudicatorOutput.moved_unsafe_rollbacks` records the indexes, and the `containment_moved` audit line carries `unsafe_rollbacks`. `find_ip_range_reasoning` now scans step and rollback text too, so range reasoning in a moved step is flagged. Red `ecb8651` (6 failed) → green `7d76f12`; 6 new tests in `tests/test_no_containment.py` and `tests/test_ip_range_reasoning.py`. Full suite **468 passed**; offline demo unchanged.
- ✅ IP range is never evidence (2026-10-20, Dream Run 1 item 11; built by Jessica): in all 3 ALERT_006 FALSE_POSITIVE runs the model cited 203.0.113.x as a TEST-NET documentation range ("synthetic or test data"). New prompt line: an IP's address range is never evidence on its own; judge the behavior. `apply_ip_range_guard` flags (never rejects) TEST-NET / RFC 5737 / documentation-reserved-example range / synthetic-test data wording in the narrative, notes and actions; code-only `ip_range_reasoning`, an audit note, and an `ip_range_reasoning` audit line. Checked on every saved narrative: it flags exactly those 3 runs. PROJECT_BRIEF section 7.1 bullet + [P12]. Red `02244c6` → green `044ae3c`; full suite **456 passed**. Needs a live re-run of ALERT_006 to show the prompt change holds.
  - Competitor candidate list (2026-11-13): `docs/competitor-ideas.md` — 10 candidate tasks from Vanta's public pages (T1 source-linked evidence, T2 orphaned account, T3 MFA posture, T4 offboarding timeline, T5 scheduled re-check, T6 internal control cross-map, T7 cited + switch-off-able AI, T8 missing-source self-check, T9 redacted shareable status, T10 IdP-group prioritisation), each with its fetched URL, files, size and rationale; Sprinto and Drata recorded as 403-blocked, so nothing from them. `tests/test_competitor_ideas.py` (6 tests); README links it. Red `4410326` → green `2b24bf7`; **682 tests pass**. Candidates only — Joe picks.
- ✅ Real-data anonymization gate (`real-data-gate`, 2026-11-14; Joe approved 2026-11-14, "yes"): the gate now allows `splunkresearch.com` only, as the public Splunk `attack_data` domain (Apache-2.0, AGENTS.md rule 1); any other non-synthetic domain still raises `AnonymizationError`. `itdr_agent/orchestrator.py::ALLOWED_EMAIL_DOMAINS = {"contoso.com", "splunkresearch.com"}`. Tests: `@splunkresearch.com` and `@contoso.com` pass; `@gmail.com`, `@splunkresearch.com.evil.io` and `@notsplunkresearch.com` still raise; an orchestrator run on a `@splunkresearch.com` alert reaches the critical-gap short-circuit. README limitation replaced by one line. Red: 2 failed, 5 passed (`tests/test_orchestrator.py -k anonymization`); green: 7 passed; full suite **703 passed** (was 697; +6). Offline evidence with `ITDR_FIXTURES_DIR=data/fixtures_real`: REAL_001/002/003 all **INSUFFICIENT_DATA** (0.0), 3 code pre-fetches, 0 model tool calls, 0 model calls, 0 questions, nothing refused; GUI offline `GuiRun` on REAL_001 finishes `done`, 3 tool calls, 0 model calls. Evidence `checklists/real-data-gate-evidence.txt`; checklist `checklists/real-data-gate.md`. `data/fixtures/` and `eval/` untouched. committed `8c79316`
- ✅ Optional public real-data set (`real-data-splunk`, 2026-11-14; Joe approved 2026-11-13, AGENTS.md rule 1 and PLAN.md reworded to allow public open-licensed sets with the license credited) DONE, committed `8c79316`: `scripts/import_splunk_azuread.py` imports the two public Splunk `attack_data` logs (`password_spraying_azuread-azuread_signin.log`, `azuread_highrisk-azure-audit.log`, technique T1110.003) into `data/fixtures_real/`. Output verified: 31 sign-ins (UPN lowercased, sorted by `createdDateTime` then `id`), 3 risk detections, 3 alerts (`REAL_001`–`REAL_003`, fixture shape, `userPrincipalName` from the detection), 31 bare profiles (invented fields `unknown`, `accountEnabled` null, `id` from the source `userId`), an empty `directory_audits.jsonl`, 3 ground-truth rows (`scenario: real_public_thin_data`, `expected_verdict: INSUFFICIENT_DATA`, `expected_mitre: []`), and `NOTICE.md` (source repo, files, T1110.003, Apache-2.0, Copyright Splunk Inc., what changed, not a real tenant). Running it twice is byte-identical. `itdr_agent/fixture_store.py`: `ITDR_FIXTURES_DIR` (unset → the synthetic default, unchanged; set → a required-file load or `FixtureNotFoundError`, no silent fallback), optional `risk_detections.jsonl` → `FixtureStore(..., risk_detections=[...])`, `now` counts detection `activityDateTime`, `risky_user_report` builds from the worst detection (atRisk wins) for a user with detections even with no sign-ins, and `_parse` normalises 7 fractional digits and one-digit hours. `tests/test_real_data.py` (15 tests) and the windows-compat write registry (now 9 writes). Red: import error (module absent). Green: **697 tests pass** (was 682). Offline REAL_001 evidence: `ITDR_FIXTURES_DIR=data/fixtures_real` loads 3 alerts / 31 sign-ins / 3 detections; the direct offline Investigator+Adjudicator path → **INSUFFICIENT_DATA** (critical gap), 3 code pre-fetches, 0 model calls, risk report high/atRisk; the README orchestrator path was refused by the gate at that time (fixed by `real-data-gate`). `data/fixtures/` (byte-identical) and `eval/` untouched. Checklist `checklists/real-data-splunk.md` (16/16 PASS).
- ✅ Microsoft Graph source note for the optional set (2026-11-14): see "Microsoft Graph Schema Sources" below — the risk-detection fields are read verbatim from the public dataset and were **not re-fetched** from Learn (no network in this run).
- ✅ Real-data status fix (Task A, pi brief 2026-11-29; no commit, brief forbids commits this session): `scripts/import_splunk_azuread.py` no longer invents a `status` on a REAL_00x alert; `itdr_agent/summary.py` `stage()` returns "Not in the data (risk detection only)" for a missing/unknown status and only a real `errorCode` 0 says "Successful (session created)"; every other `errorCode, 0` default in `summary.py` and `investigator.py` now treats a missing status as unknown (see the State block). Regenerated `data/fixtures_real/`: only `alerts.jsonl` changed. `data/fixtures/` byte-identical. 5 new tests; **715 pass**. Checklist `checklists/real-data-status.md`.
- ✅ Four-file Splunk shortlist (Task B, pi brief 2026-11-29; read-only, no downloads): `~/itdr-real-data/briefs/splunk-shortlist.md` lists 4 Azure AD/Entra `splunk/attack_data` datasets (T1110.001 x2, T1185, T1098.005) with path, technique, LFS size, what the yml shows and whether a successful sign-in is implied. GitHub API reads only; no LFS objects fetched; no 403/429.
- ✅ Torq candidate list (`torq-ideas`, 2026-11-25; docs + tests only, no agent code): Jessica read the Torq home page's "Torq AI SOC Platform" section in Chrome (7 tabs: Triage, Manage, Investigate, Respond, Threat Hunt, Report, Context); the facts are paraphrased, no quote invented. `docs/competitor-ideas.md`: the header now names two sources (Vanta 2026-11-13, Torq 2026-11-25) and still says candidates, not commitments, read-only, synthetic data; a new "Torq candidates (2026-11-25)" section adds six Q candidates in Joe's ranking — Q1 case memory (Triage + Context; builds on `itdr_agent/human.py`), Q2 hunt advisor + hunt run (Threat Hunt; Joe's own idea merged with Torq), Q3 group duplicate alerts (Triage), Q4 case board (Manage; best built after Q1), Q5 approved containment exported as commands (Respond; the agent still executes nothing, PROJECT_BRIEF C2; Torq's autonomous remediation deliberately **not** adopted; every command must be checked against Microsoft Learn and cannot be proven on synthetic data), Q6 stakeholder summary (Report; overlaps T9) — each with its Torq tab + https://torq.io/ URL, the files it would touch, size, why it fits a read-only agent, and a "Data it needs" line (Q1/Q3/Q4/Q6 = ITDR's own records (no Graph needed); Q2 = tenant-wide `signIns` (GET /auditLogs/signIns, AuditLog.Read.All, Entra ID P1 or P2) + `directoryAudits` (GET /auditLogs/directoryAudits, AuditLog.Read.All, no license stated), marked "live tenant on hold (PROGRESS / Joe's Graph plan); synthetic fixtures until then"; Q5 = no Graph read). T1-T10 are unchanged. `tests/test_torq_ideas.py` (7 tests: provenance, six in order, tab + URL per Q, files/why/"Data it needs" per Q, candidates-not-commitments, Q5 executes nothing, own-records vs Graph lines). Red `a6742fe` (torq-ideas: red) → green `8e6a591`; full suite **710 passed** (was 703; +7). Checklist `checklists/torq-ideas.md`.

## Microsoft Graph Schema Sources

Field names in `itdr_agent/data_generator.py` follow these published shapes:

| Resource | Fields used | Source |
|----------|-------------|--------|
| `signIn` (v1.0) | `riskEventTypes_v2`, `riskDetail`, `riskLevelAggregated`, `riskLevelDuringSignIn`, `riskState`, `status`, `deviceDetail`, `location`, `clientAppUsed`, `conditionalAccessStatus`, `correlationId` | https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0 |
| `mfaDetail` (beta) | `authMethod`, `authDetail` | https://learn.microsoft.com/en-us/graph/api/resources/mfadetail?view=graph-rest-beta |
| `directoryAudit` (v1.0) | `activityDateTime`, `activityDisplayName`, `category`, `correlationId`, `initiatedBy`, `targetResources`, `result`, `resultReason`, `loggedByService` | https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0 |
| `signInLocation` (v1.0) | `city`, `state`, `countryOrRegion`, `geoCoordinates` | https://learn.microsoft.com/en-us/graph/api/resources/signinlocation?view=graph-rest-1.0 |
| `deviceDetail` (v1.0) | `deviceId`, `displayName`, `operatingSystem`, `browser`, `isCompliant`, `isManaged`, `trustType` | https://learn.microsoft.com/en-us/graph/api/resources/devicedetail?view=graph-rest-1.0 |
| `user` (v1.0) | `id`, `userPrincipalName`, `displayName`, `department`, `jobTitle`, `manager`, `hireDate`, `accountEnabled` | https://learn.microsoft.com/en-us/graph/api/resources/user?view=graph-rest-1.0 |
| `riskyUser` (v1.0) | `id`, `userDisplayName`, `userPrincipalName`, `riskLevel`, `riskState`, `riskDetail`, `riskLastUpdatedDateTime`, `isDeleted`, `isProcessing` | https://learn.microsoft.com/en-us/graph/api/resources/riskyuser?view=graph-rest-1.0 |
| `networkLocationDetails` (beta `signIn` field) | `networkNames`, `networkType` (`intranet`, `extranet`, `namedNetwork`, `trusted`, `unknownFutureValue`) | https://learn.microsoft.com/en-us/graph/api/resources/networklocationdetail?view=graph-rest-beta |

Notes verified against the live docs page:
- `riskEventTypes` is **deprecated**; we emit `riskEventTypes_v2`.
- **Optional public set (2026-11-14):** `data/fixtures_real/` reads a public `UserRiskEvents` risk detection. The fields it carries (`riskEventType`, `riskLevel`, `riskState`, `riskDetail`, `activityDateTime`, `detectedDateTime`, `lastUpdatedDateTime`, `ipAddress`, `userPrincipalName`, `userId`, `userDisplayName`) come **verbatim from the source dataset**, not written by this project; the `riskyUser`-shaped report they feed uses only the confirmed `riskyUser` fields in the table above. This run had no network access, so the `riskDetection` fields were **not re-fetched** from Microsoft Learn (`https://learn.microsoft.com/en-us/graph/api/resources/riskdetection?view=graph-rest-1.0`); confirm them there when network is available.
- Valid `riskEventTypes_v2` values include `unlikelyTravel`, `anonymizedIPAddress`, `unfamiliarFeatures`.
- Anonymous IP is therefore `riskEventTypes_v2 == ["anonymizedIPAddress"]`, **not** a `riskEventType` scalar.
- `riskyUser` does **not** have `riskEventTypes_v2`; that field is on `signIn`. The `riskyUser` fields we use are confirmed on the `riskyUser` page above.
- `networkLocationDetails` is **beta-only** on `signIn` (v1.0 does not have it), so it is marked beta. `networkType` values confirmed on the `networkLocationDetail` page: `intranet`, `extranet`, `namedNetwork`, `trusted`, `unknownFutureValue`. We use `namedNetwork` + `networkNames` to mark the company VPN.

## MITRE ATT&CK Checklist

Confirmed on attack.mitre.org (all pages HTTP 200) and used by the mapper:

| Planted attack | Technique | ATT&CK page | Evidence required (skill rules) | Tests |
|----------------|-----------|-------------|------------------------------|------|
| Impossible travel | **T1078.004** — Valid Accounts: Cloud Accounts | https://attack.mitre.org/techniques/T1078/004/ | `unlikelyTravel` sign-in **in the window** | `test_impossible_travel_pattern`, `test_t1078_004_*` |
| MFA fatigue | **T1621** — Multi-Factor Authentication Request Generation | https://attack.mitre.org/techniques/T1621/ | **3+ MFA denials in 30 minutes** for the same user, in the window | `test_mfa_fatigue_pattern`, `test_t1621_*` |
| Anonymous IP | **T1090.003** — Proxy: Multi-hop Proxy | https://attack.mitre.org/techniques/T1090/003/ | `anonymizedIPAddress` sign-in in the window | `test_anonymous_ip_pattern`, `test_t1090_003_*` |
| Consent after a risky sign-in | **T1528** — Steal Application Access Token | https://attack.mitre.org/techniques/T1528/ | a risky sign-in (`unlikelyTravel`/`anonymizedIPAddress`/`unfamiliarFeatures`) **precedes** `Consent to application` in the window | `test_app_consent_after_foreign_signin_pattern`, `test_t1528_*` |
| Privilege escalation | **T1098.003** — Account Manipulation: Additional Cloud Roles | https://attack.mitre.org/techniques/T1098/003/ | `Add member to role` with the user as **TARGET**, in the window | `test_privilege_escalation_pattern`, `test_role_add_*`, `test_t1098_003_*` |

Each pattern test finds the behaviour in the generated data **and** asserts
`SCENARIO_TECHNIQUES[scenario]` equals the expected technique ID. The
Adjudicator may only output IDs present in `mitre_attack_evidence`
(`assert_mitre_claims_supported`); anything else is rejected in code.

## Fixture Decision

**Commit the fixtures.** They are fake, small, and deterministic, so they are
tracked in git under `data/fixtures/` (not gitignored). Tests may also
regenerate them from a seed via `data_generator.write_fixtures(tmp_path, seed=...)`.

## What's Next

**Review the 2026-11-29 real-data status fix and shortlist.** Jessica checks the diff; Joe OKs the commit. The status fix is uncommitted and `checklists/real-data-status.md` is the evidence.

**Joe picks from the competitor candidates.** `docs/competitor-ideas.md` now has two sourced sets: 10 candidate tasks from Vanta's public pages (2026-11-13) and six from Torq's home page (2026-11-25, Q1-Q6). My suggestion from the Vanta set is T3, then T1, then T8. The Sprinto/Drata re-attempt is a separate decision: every HTTP path returned 403, so "a different approach" means an archive (Wayback), a reader proxy, or a headless browser — and it runs outside this repo, so it needs Joe's go before any fetch (AGENTS.md rule 6).

**The ITDR Dream Run 1 fixes, starting with no containment on FP or INSUFFICIENT_DATA (item 9)** — the next work after the evaluation. The list, in order:

1. DONE: skill escape codes (`b0eabad`)
2. DONE: PROGRESS sync (`f2c5c0a`)
3. DONE: `scripts/check_progress.py` (`f791472`)
4. DONE: per-run trace logging (`315158b`)
5. DONE: unknown-user short-circuit (`9b66b7a`)
6. DONE: mandatory pre-fetch (`9b66b7a`)
7. DONE: thin-evidence confidence kept separate (`3d64faa`)
8. DONE: targeted analyst question (`3d64faa`)
9. DONE: no containment on FP or INSUFFICIENT_DATA (`c90e377`, `52713c3`)
10. DONE: code-supplied rollbacks + negation fix (`950ef7d`, `0d75c9c`)
11. DONE: TEST-NET range is never evidence (`02244c6`, `044ae3c`)

**Final evaluation (locked 2026-10-16):** 30/30 runs in `eval/final/` (`0924fc3`) — exact 80.0%, majority-of-3 80%, detection 100%, 0 of 9 benign flagged, MITRE precision 100% / recall 83.3%, agreement 93.3%. Misses: ALERT_004 (app consent) and ALERT_009 (thin data). The separate after-fix run (`eval/after-fix/`, 1 run per alert) is 10/10 with 0 false positives.

## Mistakes & Lessons

Institutional log so future sessions do not repeat these. Each row is a real
mistake made in this project, its root cause, and the rule that prevents it.

| Mistake | Root cause | Prevention rule | Fixed in |
|---------|------------|-----------------|----------|
| Wrong MITRE IDs (T1090/T1550.001/T1098) | Wrote from memory instead of checking ATT&CK | Verify every technique ID against the ATT&CK source before coding | `9f2d832` / `188a293` |
| Invented Graph fields (`riskEventTypes`, `riskLevel`) | Trusted PLAN prose over the real schema | Check every field on Microsoft Learn; use `riskEventTypes_v2`, `riskLevelAggregated`, `riskLevelDuringSignIn` | `9f2d832` / `188a293` |
| Wrong risk enum value `impossibleTravel` | Did not read the documented enum | Use the documented value (`unlikelyTravel`) | `188a293` |
| Alerts pointed at benign baseline sign-ins | Generic "first match" source selection | Each trigger/alert must reference the sign-in that demonstrates its pattern | `86976df` / `d5cdcec` |
| `directory_audits` attribute shadowed its method | Same name used for data and accessor | Name accessors `get_*` so they cannot collide with data attributes | `1e53f2d` (caught pre-commit) |
| Stray parentheses in `test_sim_api.py` | Hand-written test, no compile check | Run `py_compile` (or import) on new test files before committing | `9922656` (fixed pre-commit) |
| Landed first Checkpoint 1 without a red/green split | Did not follow the review process initially | Commit failing tests first (`red`), then code (`green`) | `9f2d832` / `188a293` |
| Started Checkpoint 2 before Checkpoint 1 fixes | Advanced without waiting for review | AGENTS.md rule 9: stop after each checkpoint, show evidence, wait | AGENTS.md rule 9 |
| Mapped `T1098.003` from role adds the user merely initiated, with no time window | `_derive` treated any role add the user touched as escalation | Check direction (user must be the target) and confine to the investigation window; tie each technique to evidence ids | `541047f` / `2d9a680` |
| Tool-data wrapper could be broken out of with `</microsoft_graph_data>` | `json.dumps` leaves `<`/`>` unescaped | Escape `<`/`>` to `\u003c`/`\u003e` so the closing tag appears exactly once | `541047f` / `2d9a680` |
| Pi's Checkpoint 7 draft: live mode was a placeholder; failed runs were never written to raw output; a run could start with only 1 request of budget left and overshoot the cap; previous days' results were dropped on resume; a 429 marked the run as done; the request estimate was a hard-coded 6 | Draft written before the tests, and the tests never ran | Write the tests first and include the live path (fake client); count requests where they are sent; reserve the worst case before a run starts; resume from the raw file, not memory | `7e847f4` / `22dd74d` |
| Checkpoint 7 fix 1 landed without a separate red commit | Tests and code committed together | Red-green holds for fixes too; red verified after the fact against the parent commit | `70217a0` |
| Eval passed the 90 s per-request cap as the orchestrator's 120 s total | One `timeout` variable reused for two different limits | Name limits by what they cap (`timeout` per request, `total_timeout` per run) and test the wiring | `ccb1b61` / `d0d6b15` |
| Emitted `riskEventTypes_v2` on a `riskyUser` record | Copied a `signIn` field onto the `riskyUser` shape | Use the graph-field-check allowlist per resource; a field on one Graph resource is not valid on another | `3e70589` |

Standing prevention rules distilled from the above:
1. Verify external facts (schemas, enum values, technique IDs) against the
   primary source before writing code — never from memory or prose.
2. Every test file must compile/import before it is committed.
3. Watch for attribute/method name collisions; accessors use a `get_` prefix.
4. Synthetic triggers must point at the evidence that proves their pattern.
5. Red-green from the first commit; stop and wait after each checkpoint.

## Decisions Made

| Decision | Why |
|----------|-----|
| ITDR instead of DLP | Boss ranked DLP first, but Microsoft is shipping a Purview DLP Alert Triage Agent via Security Copilot (M365 E5, 2026). Gap is closing fast. ITDR correlation narrative is underserved and has more runway. |
| Two-agent architecture | Investigator (tool-calling) + Adjudicator (structured reasoning). Satisfies "at least two agentic workflows." |
| Synthetic data with Faker | No real tenant, no M365 developer sandbox eligibility. |
| OpenRouter free tier | Avoids Azure OpenAI / Security Copilot licensing and governance approval cycles. |
| Confidence coercion in code, not schema | Prevents fake certainty. LLM can honestly say 0.6; orchestrator handles it. |
| Short-circuit only on critical gaps | Missing user profile or sign-in history stops the LLM. Missing audit trails alone does not. |
| Deterministic errors via injection | No flaky tests. Tests pass explicit `injected_error` parameters. |
| Integration tests separate from unit tests | Unit tests mock the LLM. Real-model runs are manual scripts, not CI. |
| `MAX_OUTPUT_TOKENS = 8192` on every call | Uncapped requests reserve ~234k tokens and 402 on any key with a limit; 8192 covers the JSON reply plus Nemotron's reasoning (smoke run used ~3k output over 8 calls). |
| Timeout default 120s | Free models are slow. Configurable via `.env`. |
| Commit inside existing repo | `~/ai-agents-class` is already a git repo with a private GitHub remote. (Superseded 2026-10-12, see below.) |
| Own repo: `~/itdr-agent` → private `ghost1226/itdr-agent` (2026-10-12) | Joe's partner runs half the evaluation and a review group will read the code; they get just this project. Full history kept (red/green commits are evidence). The old `~/ai-agents-class/itdr-agent` copy is frozen so the two never drift. |
| Lightweight deps | Dropped `presidio-analyzer` (pulls spaCy + large model) and `python-docx` (unused). Synthetic domain regex check is sufficient for anonymization. |
| Fixtures: commit them | Fake, small, deterministic JSONL. Tests can also regenerate from seed. |
| `riskEventTypes_v2`, not the deprecated `riskEventTypes` | Matches current Graph; anonymous IP surfaces here as `anonymizedIPAddress`. |
| Impossible travel value is `unlikelyTravel` | That is the real `riskEventTypes_v2` value; "impossibleTravel" does not exist in the enum. |
| MITRE IDs corrected | anonymous IP `T1090.003`, app consent `T1528`, privilege escalation `T1098.003` (review feedback). |
| Deterministic IDs via seeded RNG, not Faker | `uuid.UUID(int=rng.getrandbits(128))` keeps IDs stable across code changes that alter Faker call order. |
| Alerts fixture included in Checkpoint 1 | The architecture and CLI need alert IDs; generating them alongside sign-ins keeps the simulator self-contained. |
| Scenario UPNs exposed as `SCENARIO_UPNS` | Tests and later tools need a stable way to locate the 5 planted attack patterns. |
| `is_critical_gap` enforced by a model validator | Callers cannot claim no critical gap when profile or sign-in history is missing. |
| Confidence guardrail as a plain function | Pydantic validators run on construction and would block honest low-confidence reports. The orchestrator applies policy explicitly. |
| `Verdict` as `str, Enum` | Serializes cleanly to JSON and compares naturally with plain strings in tests. |
| Red-green commits from Checkpoint 1 onward | Review requirement: failing tests are committed first (`checkpoint-1: red`), then the code (`checkpoint-1: green`). |
| Scenario-aware alert selection | Each alert's `riskEventTypes_v2`/`status` must point at the sign-in that demonstrates its pattern, or the downstream Investigator gets a meaningless trigger. |
| Simulated Graph errors raise `SimulatedGraphError` | Mirrors real Graph HTTP failures so the Investigator's retry logic can be exercised via `injected_error`; `status_code` carries 429/500. |
| Fixture store "now" = newest synthetic event | Makes `hours` windowing deterministic without a wall clock, keeping tests reproducible. |
| `get_directory_audits` method name (not `directory_audits`) | Avoids shadowing the store's `directory_audits` list attribute. |
| **Custom ReAct loop, not smolagents** | Review requires every attempt (including retries) to count toward an exact 8-call cap, retry-once, and data-gap recording. A custom loop makes those semantics explicit and the LLM fully mockable with no network, no extra dependency, no license/pip-audit churn. |
| **Register `get_risky_user_report` as the 5th tool** | Reverses the earlier "drop it" call: it is the strongest single risk signal and feeds `risk_indicators` and MITRE mapping directly, so keeping it improves the dossier. |
| Tool output wrapped in `<microsoft_graph_data untrusted="true">` | Tool output is data, not instructions. Prompt-injection text inside a log is serialized and delimited, and the system prompt forbids following it. Tested. |
| Dossier facts assembled from verbatim tool output | Prevents hallucination: the LLM only chooses which tools to call; sign-in/audit records must match fixtures by id. Risk/MITRE are derived in code. |
| Retry-once then `data_gaps`; attempts count toward cap | Matches review: persistent 429/500 is retried once, recorded, and investigation continues; persistent failures consume 2 of the 8 calls. |
| MITRE derivation is windowed and direction-aware | Only in-window events count; `T1098.003` requires the investigated user to be the **target** of the role add. Being the initiator yields indicator "user granted a role to another account" and no escalation claim. |
| Each technique stores evidence ids (`mitre_attack_evidence`) | The Adjudicator can verify every MITRE claim against the exact sign-in/audit record it came from. |
| Tool wrapper escapes `<`/`>` | A log field containing `</microsoft_graph_data>` cannot break out of the untrusted-data block. |
| Background role changes only by `ADMIN_UPNS` | Ordinary staff (e.g. Sales) initiating role changes must not look like an attack; role adds are IT-admin noise, and baseline role targets exclude scenario users. |
| Ground truth in `data/fixtures/ground_truth.jsonl` | Labels (`scenario`, `expected_verdict`, `expected_mitre`, `is_benign`) must never reach the model. Tests and `scripts/evaluate.py` are the only readers; `alerts.jsonl` stays Graph-shaped via `ALERT_FIELD_ALLOWLIST`. |
| `benign_admin_role` keeps `T1098.003` in `expected_mitre` | The role-add pattern is real; deciding it is legitimate (helpdesk ticket) is the analyst's/Adjudicator's job, not the mapper's. |
| Three benign + thin-data + unknown alerts | False-positive control and the low-confidence `ask_user` path need ground-truth cases. |
| graph-field-check allowlist test per resource | Catches invented/renamed fields; it caught `riskyUser.riskEventTypes_v2`. |
| `user_context.jsonl` (home city, known devices, stable IPs) | Realistic baseline noise; lets tests prove benign cases are physically plausible without putting project fields in Graph records. |
| `benign_vpn` uses beta `networkLocationDetails` | The agent cannot know `198.51.100.x` is the company VPN from the IP alone; a trusted named network is the Graph-native explanation. |
| Evaluation needs `--live` explicitly | A bare `python scripts/evaluate.py` must never spend the free daily requests by accident. |
| Budget reserves the worst case before each run | A run cut off mid-way wastes its requests; starting only with 10 requests of room keeps a session at or under 45 (free cap 50). |
| UTC day for the request counter | Assumed to match the free tier's daily window; a 429 stops the session anyway, so a mismatch costs a retry, not an overrun. |
| SDK retries off (`max_retries=0`) | The OpenAI SDK retries twice by default, which would spend extra requests unseen. |
| 429 / budget / auth stops leave the run pending | A rate limit says nothing about the model, so it is not scored; the run is redone next session and the stop is logged in `interruptions.jsonl`. |
| Failed runs count as wrong in the headline accuracy | Otherwise a model that crashes on hard alerts would look more accurate. The accuracy over scored runs is shown beside it. |
| Detection accuracy excludes the 2 INSUFFICIENT_DATA alerts | They are neither attack nor benign; exact accuracy already scores them. |
| Alert is allowlisted + wrapped like tool output | The full alert record (including `scenario`) must never reach the model; `build_alert_prompt` applies `ALERT_FIELD_ALLOWLIST` and the untrusted-data wrapper. |

## Open Problems

1. ~~**Which free OpenRouter model?**~~ **Resolved (Checkpoint 5):** `google/gemma-4-31b-it:free`, confirmed free with a 262,144-token context on the OpenRouter models API and model page.
2. ~~**Framework choice for Investigator.**~~ **Resolved (Checkpoint 4):** lightweight custom ReAct loop (exact cap, retry-once, fully mockable).
3. **Eval model ≠ Checkpoint 5 model.** Gemma 4 31B (free) was rate-limited upstream; the evaluation runs on Nemotron 3 Super (free). Free models can change or vanish, so results may not reproduce later. Say so in PROJECT_BRIEF "Limits and risks".
4. ~~**Model overclaims actions.**~~ **Fixed 2026-10-13** (`d0d6b15`): recommend-only prompt rule + action-claim guard that flags (does not reject) and logs `action_claim`. Runs before the fix are not re-scored.
5. ~~**Orchestrator total timeout not enforced.**~~ **Fixed 2026-10-13** (`d0d6b15`), including the eval passing 90 s instead of 120 s.
8. **Mid-eval code change.** 12 of Joe's runs predate fixes 2 and 3; say so in PROJECT_BRIEF.
10. **Confidently wrong on thin data (2026-10-14). Guard added 2026-10-16 (`d12a110`), baseline fixed 2026-10-18 (`8e5db38`, #34); after-fix ALERT_009 → INSUFFICIENT_DATA (1 run).** ALERT_009 (expected INSUFFICIENT_DATA) came back FALSE_POSITIVE at 0.90-0.92 in all 3 runs: missing evidence read as benign, so the 0.7 guardrail and the one question never fired. No code change mid-eval (Joe, 2026-10-14); any fix comes after the eval, with ALERT_009 re-run as a separate after-fix row. Say so in PROJECT_BRIEF.
11. ~~**Model selection is inconsistent.**~~ **Fixed 2026-10-16** (`f7a0c62`): one default (Nemotron), EVAL_MODEL everywhere. The CLI and eval read `EVAL_MODEL`, `scripts/run_investigator_live.py` requires `OPENROUTER_MODEL` (not in `.env.example`), `scripts/run_adjudicator_live.py` takes an argument. README documents each as is; unifying them is Joe's call.
9. ~~**Unsafe rollbacks.**~~ **Fixed 2026-10-13** (fix 3): flagged, warned, logged; still pattern-based, so a reworded unsafe rollback can slip through.
7. **Free tier makes the eval slow:** ~8 requests/run, 45/day with worst-case reservation → ~6 days for 30 runs ($10 of credits would make it one day).

12. **Thin-data threshold picked knowing the test data (2026-10-16).** `MIN_BASELINE_SIGN_INS = 3` matches the generator's thin_data (1-2 sign-ins); ALERT_006 has exactly 3. Judgment call, not measured.
15. **Shared test dossier is thin (2026-10-16).** 1 sign-in, no audits; one test adjusted to 3 sign-ins in `d12a110`.
20. **After-fix is 1 run per alert (2026-10-18).** Joe's call ("1 run each"): proof the #14/#34 fixes work, not a new 3-run accuracy number. The locked final eval (`eval/final/`) stays the headline.
21. **Baseline window picked knowing the test data (2026-10-18).** `BASELINE_HOURS = 168` covers every fixture user's full history. A real tenant needs a window chosen from real alert volume.

Full discussion list (incl. Pi's draft gaps and the build-agent budget stall): Joe's vault, "ITDR Agent — Build Journal", "Problems to talk about".

## Commit History

_Hashes up to the 2026-10-12 move to `~/itdr-agent` are from the pre-move copy and resolve in the frozen `~/ai-agents-class` repo, not this one, so those entries are historical labels, not current hashes. The block below lists the current repo's commits that were missing from the list._

- `f186259` — checkpoint-0: skeleton, venv, pinned deps, pip-audit clean, red-green TDD
- `5528d5e` — checkpoint-0: update PROGRESS.md
- `cf443c5` — checkpoint-1: synthetic data generator with 5 MITRE ATT&CK patterns
- `495f9eb` — checkpoint-1: update PROGRESS.md
- `d445d00` — checkpoint-2: pydantic schemas, critical-gap rule, confidence guardrail
- `703d310` — checkpoint-2: update PROGRESS.md
- `19ec859` — checkpoint-0-fix: bump openai to 3.26.1, harden timeout test against real .env
- `9f2d832` — checkpoint-1: red — real Graph field names, corrected MITRE IDs, byte-stable and synthetic-domain tests
- `188a293` — checkpoint-1: green — Graph-accurate fields, corrected MITRE IDs, byte-identical fixtures
- `9d2a539` — checkpoint-1: update PROGRESS.md with Graph sources, MITRE checklist, red/green commits
- `86976df` — checkpoint-1-fix: red — alerts must reference their planted pattern evidence
- `d5cdcec` — checkpoint-1-fix: green — scenario-aware alert selection points at real pattern evidence
- `5de4076` — checkpoint-1-fix: docs — AGENTS.md stop-and-wait rule, update PROGRESS.md
- `d022092` — checkpoint-0-fix: skip venv test on a fresh clone instead of failing
- `9922656` — checkpoint-3: red — simulated Graph layer endpoint and error-injection tests
- `1e53f2d` — checkpoint-3: green — simulated Graph layer with fixture store and deterministic error injection
- `54ae871` — checkpoint-3: update PROGRESS.md
- `747ce5c` — governance: add Mistakes & Lessons log to PROGRESS.md
- `47e17ec` — checkpoint-4: red — Investigator loop, cap, retry, no-hallucination, prompt-safety tests
- `5121f03` — checkpoint-4: green — custom ReAct Investigator with 5 tools, retry-once, cap, data-wrapped output
- `f5f7ed3` — checkpoint-4: update PROGRESS.md with agent-loop and tool decisions
- `541047f` — checkpoint-4-fix: red — MITRE direction/window/evidence tests and wrapper-breakout test
- `2d9a680` — checkpoint-4-fix: green — direction/time-aware MITRE with evidence ids, escaped wrapper, admin-only role noise
- `139ffea` — plan: rubric additions, ground-truth split, 3 approved project skills
- `d49281d` — checkpoint-1b: red — benign/thin/unknown alerts, ground-truth split, graph field allowlist, riskyUser fix
- `3e70589` — checkpoint-1b: green — benign/thin/unknown alerts, ground-truth split, field allowlist, riskyUser fix
- `18a74d0` — checkpoint-1b-fix: red — home-city/known-device/IP baseline, real-flight travel, named-network VPN, admin-only audits, benign plausibility
- `49edfdc` — checkpoint-1b-fix: green — home-city/known-device/IP baseline, real-flight travel, named-network VPN, admin-only audits
- `72418ed` — checkpoint-1b-fix2: red — benign role target must be unique; no cross-scenario contamination
- `0438e4c` — checkpoint-1b-fix2: green — unique ordinary helpdesk target for benign role add
- `377d586` — checkpoint-4-task8: red — alert allowlist + untrusted-data wrapper tests
- `5dd360d` — checkpoint-4-task8: green — allowlist + untrusted-data wrapper for the alert
- `f2fa5c9` — checkpoint-4-task8: update PROGRESS.md (wrapper, commits, next)
- `230b571` — checkpoint-5: record free OpenRouter model (google/gemma-4-31b-it:free)
- `a2ed3f5` — checkpoint-5: red — adjudicator, T1078.004, T1621 30-min, T1528 prior risky sign-in, MITRE guard
- `cdac646` — checkpoint-5: green — Adjudicator, T1078.004, T1621 30-min burst, T1528 prior risky sign-in, MITRE guard
- `2e6a950` — checkpoint-5-fix: red — prompt FALSE_POSITIVE/sub-technique guidance, faithful sample mocks, no bare T1078
- `221a907` — checkpoint-5-fix: green — prompt guidance, faithful sample mocks, T1078.004 comment
- `01212d6` — checkpoint-5-fix2: red — move samples to scripts, no ground truth in package, verdict-specific containment, all 10 alerts
- `c6d7132` — checkpoint-5-fix2: green — samples under scripts, evidence-derived benign narratives, verdict-specific containment
- `45ebedd` — checkpoint-5-fix3: red — expected only for ticket-backed FALSE_POSITIVE, no pseudo containment step, all-narrative-facts test
- `8e8912c` — checkpoint-5-fix3: green — expected only for ticket-backed FALSE_POSITIVE, benign containment steps empty
- `efe5d05` — checkpoint-6: red — orchestrator, HITL approve/edit/reject, one ask/re-adjudication, MITRE guard, short-circuit, anonymization
- `b6d266d` — checkpoint-6: green — orchestrator, governance, HITL ask/review, MITRE guard wiring, CLI + offline demo
- `70217a0` — checkpoint-7-fix1: add run_id to every audit line in orchestrator
- `7e847f4` — checkpoint-7: red — evaluation harness tests (budget, resume, failure rows, metrics, dry run)
- `22dd74d` — checkpoint-7: green — evaluation harness: real orchestrator runs, request budget + pacing, resume, failure rows, metrics, dry run
- `f34b67e` — checkpoint-7-fix: red — 400/404 stop, 5xx/connection errors skip and retry, subset runs report against the full plan
- `f6cd9af` — checkpoint-7-fix: green — same
- `1ffb60f` — checkpoint-7-split: red — per-person progress line and combining two people's results
- `55cddaa` — checkpoint-7-split: green — per-person progress line and --combine for two people's results
- `7990b79` — Eval day 1 (2026-10-12, Joe's half): ALERT_001 x3, ALERT_002 x3 on Nemotron
- `3c65367` — Eval day 2 (2026-10-13, Joe's half): ALERT_003 x3, ALERT_006 x3 on Nemotron
- `ccb1b61` — checkpoint-7-fix2: red — total timeout + action-claim tests
- `d0d6b15` — checkpoint-7-fix2: green — total timeout enforced, action-claim guard, recommend-only prompt
- `658dbb1` — checkpoint-7-fix3: red — unsafe-rollback tests
- `1a83ccb` — checkpoint-7-fix3: green — unsafe-rollback guard, reviewer warning, audit line, prompt rule
- `a7f74fb` — Eval day 3 (2026-10-14, Joe's half): ALERT_009 x3 on Nemotron
- `8642520` — max-tokens: red — every model call must cap output tokens
- `7fefa50` — max-tokens: green — config.MAX_OUTPUT_TOKENS=8192 on all 5 calls
- `30d2503` — problem-22: red — CliReviewer must reject blank/typo, re-ask blank edit, and abort on EOF
- `2d56034` — problem-22: green — CliReviewer accepts only approve/edit/reject, re-asks on blank/typo, aborts on EOF
- `ada82b9` — max-tokens: update PROGRESS.md
- `3395db6` — gui-batch1-summary: red — pure alert summaries
- `9ab4e11` — gui-batch1-summary: green — pure alert summaries and shared report-summary lines
- `4b52e3e` — gui-batch1-showverdict: red — show the report summary before the question and each review step
- `fa37ffe` — gui-batch1-showverdict: green — optional show_report hook; verdict summary on question/review
- `ecbf6b4` — gui-batch1-queue: red — incident queue home
- `bd1416c` — gui-batch1-queue: green — incident queue home (written by Pi, committed by Jessica)
- `3331ca2` — gui-batch1-summary-fix: red — SUSPICIOUS verdict has no conclusion
- `71143b7` — gui-batch1-summary-fix: green — SUSPICIOUS conclusion in the incident note
- `33c00f8` — Merge PR #1: partner evaluation results (ALERT_004, 005, 007, 008, 010 x3)
- `0924fc3` — Combined evaluation: 30 of 30 runs
- `bf41698` — token-meter: red — per-run token totals in the CLI, GUI, and audit log
- `3f9bf8a` — token-meter: green — TokenMeter per run; CLI, GUI, audit log
- `d068a4a` — problem-14: red — thin evidence cannot support a FALSE_POSITIVE
- `d12a110` — problem-14: green — thin-evidence guard, prompt rule, audit line
- `695c8f0` — token-cut: red — investigator sees sign-in summaries, compact JSON
- `b6d5a5a` — token-cut: green — sign-in summary for the investigator model; compact JSON
- `e8a5c6e` — verdict-box: green — what-happened summary, Joe's ticket format, found-What in the incident note
- `b6e7aba` — verdict-box-top: green — What happened right below the alert line
- `49fb1c3` — default-model: red — one default model everywhere
- `f7a0c62` — default-model: green — Nemotron is the default; EVAL_MODEL overrides
- `02812a4` — problem-31: red — audit line records the rollback
- `9049423` — problem-31: green — rollback + unsafe_rollback in containment_decision
- `1b3fab2` — problem-32: red — Edit can change the rollback
- `2606755` — problem-32: green — editable rollback, re-checked, logged
- `d96de9f` — problem-33: red — prompt no longer carries the thin-data rule
- `972ee9a` — problem-33: green — prompt rule removed; code guard only
- `dd730bd` — problem-34: red — thin-data guard must use its own 7-day baseline
- `8e5db38` — problem-34: green — guard counts the user's last 7 days itself

**Previously missing from this list (added 2026-10-20):**

- `1e1b3c8` — Move home to its own repo (~/itdr-agent); freeze the ai-agents-class copy
- `9174eb4` — Partner evaluation results
- `720e87f` — checkpoint-7-fix2: update PROGRESS.md (timeout + action-claim guard, mid-eval note)
- `416d235` — PROJECT_BRIEF: section 7 Limits and risks (cited, claims to verify); other sections stubbed
- `c8ca54d` — PROJECT_BRIEF: sections 1-6 (problem, users, why agentic, definition of done, flow, Microsoft comparison) and section 9 citations
- `9cc8f7b` — checkpoint-7-fix3: update PROGRESS.md (unsafe-rollback guard)
- `8d63557` — PROJECT_BRIEF: note fix 3 (unsafe-rollback guard) in 7.2 and 7.5, with citations
- `7d96abd` — Final step: README (all 13 PLAN items) + PROGRESS update
- `2bcef30` — gui: optional Streamlit dependency (requirements-gui.txt), usage stats off, localhost only
- `eeb58c8` — gui: red — GuiRun controller tests (tool-call log, ask/answer/cancel, approve/edit/reject, warnings, timeout, errors)
- `b35af8b` — gui: green — GuiRun runs the orchestrator on a worker thread and is its reviewer
- `3455cd0` — gui: red — app.py page tests (offline AppTest: tool calls, approve/edit/reject, ask/answer/skip, short-circuit, key never shown)
- `12112dc` — gui: green — app.py local Streamlit reviewer (offline demo + live mode)
- `ae0feae` — gui: hide Streamlit's Deploy button (toolbarMode minimal); this app is localhost-only
- `de1525e` — gui-fix: red — a slow run must not rerun the whole page while working (live mode flashed)
- `a68a2b0` — gui-fix: green — while working, update the tool-call list in place under a spinner; rerun once when the run needs the analyst or ends
- `674534a` — problem-22: update PROGRESS.md (red/green hashes, 301 tests)
- `ea0e60b` — gui-batch1: update PROGRESS.md (batch 1 done, 336 tests)
- `1500652` — Partner evaluation results
- `8b9c97e` — README + PROGRESS: combined evaluation results
- `715c8ef` — token-meter: update PROGRESS.md (live check matched)
- `116aeec` — PROJECT_BRIEF section 7: final 30-run numbers
- `1c2cfe8` — PROJECT_BRIEF section 8: practical value
- `6e23cdd` — PROGRESS: thin-evidence guard, token cut, new open problems 12-17
- `d74bfff` — README: Run the GUI section
- `8cbc977` — verdict-box: update PROGRESS.md
- `6f254da` — verdict-box-top: update PROGRESS.md
- `f5df2f6` — default-model: update PROGRESS.md (#11 fixed)
- `9e75a11` — problem-31: update PROGRESS.md; open problem 18 (edit can't change a rollback)
- `31da58d` — problem-32: update PROGRESS.md
- `2316e52` — problem-33: update PROGRESS.md
- `b32c8d6` — after-fix eval complete (1 run per alert) + README/brief/PROGRESS notes
- `b0eabad` — skill-doc: restore lost escape codes in untrusted-data-wrapping rule 1
- `19a9fc1` — PROGRESS: reopen problem 14 (Investigator skips needed tools); correct pre-move hash note
- `d33eb1e` — PROGRESS: list the ITDR Dream Run 1 fixes in What's Next
- `1145502` — check-progress: red — tests for scripts/check_progress.py (temp git repo)
- `f791472` — check-progress: green — scripts/check_progress.py + AGENTS rule 10 + PROGRESS
- `315158b` — trace-logging: red — per-run trace files + run-line model/mode/trace_path; mock/offline to audit-mock
- `782ef36` — trace-logging: green — per-run traces, run-line model/mode/trace_path, mock/offline to audit-mock, eval token meter
- `f8b8150` — trace-logging: update PROGRESS.md (red/green hashes, Dream Run items 3-4 done)
- `24037a4` — trace-logging: red — run-line commit field, plain mode (default unknown), trace on failure, tool error class
- `bebb40d` — trace-logging: green — run-line commit field, plain mode (default unknown), trace on failure, tool error class
- `98c4a4a` — trace-logging: update PROGRESS.md (follow-up red/green hashes)
- `9b66b7a` — prefetch: red — code pre-fetch before the ReAct loop; ALERT_010 makes 0 model calls
- `897d966` — prefetch: green — code pre-fetch (profile, sign-ins, audits @168) before the ReAct loop
- `3f0f15f` — prefetch: update PROGRESS.md (green hash, Dream Run items 5-6 done)
- `3d64faa` — analyst-question: red — trigger-based question templates, model_verdict/model_confidence display, ask_user trigger
- `8866e41` — analyst-question: green — trigger-based question, model_verdict/model_confidence, ask_user trigger, 'Model said … Changed to …' display
- `b85c569` — analyst-question: update PROGRESS.md (green hash, Dream Run items 7-8 done)
- `c90e377` — no-containment: red — FALSE_POSITIVE/INSUFFICIENT_DATA steps move to recommended actions
- `52713c3` — no-containment: green — steps move to recommended actions, containment_moved audit line
- `f8fd3d1` — no-containment: update PROGRESS.md (Dream Run item 9 done)
- `950ef7d` — rollback-fatigue: red — negated restores are safe; known one-way steps get a standard rollback
- `0d75c9c` — rollback-fatigue: green — negation fix, standard rollbacks, standard_rollback audit line
- `a679770` — rollback-fatigue: update PROGRESS.md (Dream Run item 10 done)
- `02244c6` — ip-range: red — an IP's address range is never evidence
- `044ae3c` — ip-range: green — prompt line, IP-range guard, ip_range_reasoning audit line
- `99112cf` — ip-range: PROJECT_BRIEF 7.1 limit + PROGRESS.md (Dream Run item 11 done; all 11 built)
- `27f146f` — review-fix-1: red — "I don't know" and "suspicious" answers keep the thin-evidence guard on; options from one constant
- `ecb8651` — review-fix-2: red — moved steps get standard rollbacks first, flagged unsafe undos, logged; IP-range guard scans step text
- `c2cb84b` — review-fix-1: green — supplies_context; ANALYST_OPTIONS shared
- `7d76f12` — review-fix-2: green — standard rollbacks before the move; moved unsafe undos flagged, moved_unsafe_rollbacks, logged; IP-range guard scans steps
- `027d45b` — review-fixes-1-2: update PROGRESS.md
- `f6b352a` — voice-batch: README (batch + voice sections, whisper-server launch line, test count) + PROGRESS.md (4 steps, hashes, State block)
- `f3a1eb3` — voice: wake word is z (Whisper spellings Z / Zee / Zed), zero dropped; hint, read-back, README and tests follow
- `7fcf711` — voice-fix: two test strings the rename missed; verb-stem matching; PROGRESS
- `b9aabd0` — voice-fix: PROGRESS.md lists f6b352a, f3a1eb3, 7fcf711
- `79a29cf` — review-fix-6-7: red
- `73ac9c1` — review-fix-6-7: green — pillow pin + tripwire; ask() EOF, aborted audit line, CLI exit 3
- `33ed264` — review-fix-6-7: update PROGRESS.md
- `a6a2d0b` — review-fix-6: six pillow advisories, suite count 539
- `9ebf705` — review-fix-6: PROGRESS.md hashes
- `497d308` — review-fix-4-8: red
- `6ff0242` — review-fix-4-8: green — prefetch_calls, baseline_calls, baseline lookups in the trace; negation anywhere in the clause
- `521e241` — review-fix-9: docs
- `120c145` — review-fix-4-8-9: update PROGRESS.md
- `dbba44f` — gui-rebuild-1: red — brand theme in config.toml, header strip with the mark, LAYER ZERO, nav and mode pill
- `16941d5` — gui-rebuild-1: green — brand theme (Night/Panel/Signal/Text, IBM Plex via Google Fonts), header strip with the mark, LAYER ZERO, nav and mode pill
- `6e14bda` — gui-rebuild-2: red — alert line, technique names, blast radius and technique cards from code, the four cards on the run page
- `d5f0079` — gui-rebuild-2: green — alert chip line (what · app · place · time, no IP), code-built headline, Verdict / Technique / Blast radius / Status cards from code-owned fields
- `390efb1` — gui-rebuild-2: headline as a 26px div (not Streamlit's h1), no page title on the run page
- `d95b63f` — gui-rebuild-3: red — evidence_tree from the dossier (user / baseline / burst / lit rows / audits, no IP), drawn on the run page with a time scrubber
- `d180d88` — gui-rebuild-3: green — evidence_tree (user / baseline / burst within 1 h / rows lit by their technique evidence / audits, no IP) drawn as the Evidence tree panel with a replay scrubber
- `fac6145` — gui-rebuild-4: red — describe_tool_result in plain words, tool calls carry a summary, the Agent activity feed replaces the raw tool-call list
- `20719ec` — gui-rebuild-4: green — Agent activity feed (real tool names, results in plain words via describe_tool_result, pre-fetches marked by code, verdict line, waiting / closed, tokens) beside the evidence tree; raw tool-call list removed
- `d62fd57` — gui-rebuild-5: red — GuiRun.decisions per step; Containment: your countersign panel with Step k of N, buttons, edit/reject boxes tucked away, narrative and ticket kept
- `78ad3fe` — gui-rebuild-5: green — Containment: your countersign panel (every step listed, the active one marked, decided ones keep Approved / Edited / Rejected, Step k of N), edit/reject boxes in an expander, narrative + ticket panel before the decision
- `75782e7` — gui-rebuild-5: layout test follows the narrative panel (the bold Verdict line is gone)
- `b6e619c` — gui-rebuild-6: red — queue page: panel header instead of the H1, styled table marker, data intact under styling
- `9150e67` — gui-rebuild-6: green — queue panel header instead of the H1, filters in one row, severity and status colored in the brand palette (data untouched), action buttons grouped on the queue and the review
- `cfd8e79` — gui-rebuild-6: styled queue table, grouped action buttons (the part the previous commit missed)
- `b511867` — gui-rebuild-6: the title check allows the sidebar brand title
- `be0d725` — gui-rebuild-7: red — evidence_detail in words, report with readable evidence and the audit trail behind an expander, the alert shown before a run, short Open label
- `a045db5` — gui-rebuild-7: green — report as panels (incident note, narrative, MITRE techniques with readable evidence lines, kept steps, actions, audit notes), dossier and audit trail behind expanders, the alert shown with cards before a run, short Open label
- `455e71d` — gui-rebuild-7: evidence lines in time order; README describes the Countersign GUI
- `239c8fd` — gui-rebuild: PROGRESS.md (7 checkpoints with hashes, State block)
- `8a7f96f` — gui-rebuild-8: red — clickable nav, Audit log page, this-run filter, raw JSON, corrupt-line skip (6 failing AppTest tests)
- `a88c055` — gui-rebuild-8: green — clickable nav (buttons, not links, so runs survive), Audit log page (both files, filters, this-run link, raw JSON as code, corrupt lines skipped)
- `172aa2b` — gui-rebuild-8: README describes the nav and the Audit log page; PROGRESS checkpoint 8 with hashes
- `d6d753b` — windows-pass: red — gitattributes, LF on every text write, CLI UTF-8 stdout, README Windows lines, windows-latest CI (5 failing tests)
- `079c2a0` — windows-pass: green — .gitattributes eol=lf, newline LF on all 7 text writes, CLI stdout UTF-8, README Windows setup + whisper-server.exe, pytest on windows-latest and ubuntu-latest
- `c5b1fef` — windows-pass: PROGRESS.md State block, What's Done entry, commit history
- `19fec28` — (partner, TraLawJohn, 2026-10-22) Update date formatting in summary function for cross-platforming: `%-d` → `.day` in `summary._span` (Unix-only strftime flag; raises on Windows)
- `69218f2` — merge of the partner's 19fec28 into the Windows pass
- `c5ad3c6` — windows-pass: test pins the partner's %-d fix (no Unix-only strftime flags in the package or app)
- `b7eedeb` — windows-pass: PROGRESS.md records the partner's 19fec28, the merge and the pin test
- `71d6d0d` — windows-pass: tests read repo files as UTF-8 (first Windows CI run: cp1252 could not decode app.py, 3 failures; Ubuntu green)
- `ff5f72b` — windows-pass: PROGRESS.md records the first Windows CI run and the UTF-8 test-read fix (second CI run on this commit: both jobs green)
- `baed621` — windows-pass: PROGRESS.md: second CI run green on both OSes; the cp1252 byte was the report's bullet character, not an em dash
- `95565c2` — bad-reply: red — OpenRouter wrappers retry a non-JSON reply once then raise BadReplyError; trace keeps the error message (5 failing tests, one of the six passed already)
- `6fc286a` — bad-reply: green — retry + BadReplyError with finish reason and sample; trace keeps the message; meter test covers both attempts
- `22b11f1` — bad-reply: PROGRESS.md State block, What's Done entry, commit history
- `72993bf` — opus-fix-1: red — take the JSON object embedded in prose; when none, retry once with a JSON-only nudge (real ALERT_003/009 replies as fixtures)
- `ed690c7` — opus-fix-1: green — _first_json_object + _json_in; the retry adds a JSON-only nudge turn; adjudicator returns the embedded object
- `0b0b944` — opus-fix-3: red — voice: z run all high/medium/low/none alerts, z run all checked alerts, plain z run all unchanged
- `7e09eb3` — opus-fix-3: green — voice run_level and run_checked; read-back names the count; hint + README rows
- `ebc463e` — opus-fix-2: red — batch progress line updated in place; GuiRun exposes meter + started; no full rerun every poll
- `e7dee65` — opus-fix-2: green — queue busy block polls batch.wait in place with a progress line and redraws only when a run parks or finishes
- `b6cadfe` — voice-batch-1-2: red — GUI named Countersign: Layer Zero; Back to queue keeps a waiting run; two waiting runs keep their own steps
- `9dd783a` — voice-batch-1-2: green — GUI named Countersign: Layer Zero; runs kept by alert id so Back to queue parks a waiting run; queue status derived live; Open selected button
- `34a48cd` — voice-batch-3: red — BatchRunner runs alerts one at a time and parks waiting runs; Run selected / Run all; live cost line
- `a611165` — voice-batch-3: green — BatchRunner (one alert investigates at a time, waiting runs parked); Run selected / Run all with Queued/Running statuses and a free-tier cost line
- `1ce4be1` — voice-batch-4: red — voice.py (wake word zero, code parser, whisper client), typed fallback, read-back confirm on approve/reject/edit
- `03daa8e` — voice-batch-4: green — voice.py (wake word zero, code grammar, whisper.cpp client), mic + typed command panel, read-back confirm on approve/reject/edit, Whisper status line
- `9f0c211` — opus-fixes: PROGRESS.md State block, What's Done entry, commit history
- `83b8aab` — PROGRESS.md: correct the approval time for the Opus fixes (11:10 AM, from the commit timestamps)
- `ad052db` — llm-reply-trace: red — tests for per-attempt llm_replies (RunTrace.record_llm_reply, capped 300-char sample, orchestrator-wired on_reply hook on both OpenRouter wrappers)
- `d278a4d` — llm-reply-trace: green — RunTrace.record_llm_reply + llm_replies in to_dict; both OpenRouter wrappers call an optional on_reply on every attempt; orchestrator wires both LLMs to the trace
- `9fca75a` — llm-reply-trace: PROGRESS.md State block, What's Done entry, commit history (also lists the two 2026-10-23 opus-fixes commits check_progress.py was flagging)
- `0055331` — windows-pass-2: red — every subprocess text call must pass encoding='utf-8' (locale cp1252 can crash check_progress on a non-ASCII commit subject and silently cleans orchestrator._tree_is_dirty)
- `029611c` — windows-pass-2: green — the 3 git subprocess calls decode as utf-8 with errors='replace' (locale cp1252 no longer crashes check_progress or mislabels _tree_is_dirty)
- `40d81d1` — windows-pass-2: PROGRESS.md State block, What's Done entry, commit history (also lists 9fca75a, which became non-HEAD)
- `d1005be` — eval-provenance: red — every eval raw record must name the code version (commit), not just model and day (open problem #17)
- `39d61a2` — eval-provenance: green — run_evaluation stamps every raw/interruption record with the code version (_git_short_hash, once per session); --combine carries it through
- `3b705b6` — eval-provenance: README truth pass (550 → 637 tests, provenance bullet) + PROGRESS.md State block, What's Done, commit history, open problem #17 closed
- `c9f13d8` — finish-check for Pi: scripts/finish_check.py (copied from Joe's skill), checklists/ folder, PROGRESS names Pi's next task (per-call reply log) and the checklist rule
- `7644fe6` — rerun: red — one-command re-run of ALERT_006 x3, ALERT_004 x3, ALERT_009, ALERT_010 via scripts/rerun.py (plan, grouping, dry-run, key/flag guards)
- `6005d28` — rerun: green — scripts/rerun.py encodes Joe's plan, groups by run count, shares the eval budget/state in eval/rerun/, and prints per-run verdicts vs ground truth
- `be20701` — rerun: README + PROGRESS + checklists — rerun State/What's Done/history; backfill checklists/rerun.md and checklists/llm-reply-trace.md (both PASS finish_check); mark the per-call reply log done and record the finish-check rule
- `789a879` — reply-log: finish-check checklist checklists/reply-log.md (8/8 PASS) for the per-call reply log; supersedes checklists/llm-reply-trace.md; PROGRESS names it and lists be20701
- `3200593` — rerun: live attempt diary — Nvidia free route still 404 (1 request, 0 of 8 runs); record eval/rerun/interruptions.jsonl at 789a879 in PROGRESS and list 789a879
- `7a3475b` — review-fixes: red — check_progress stdout UTF-8 guard test; subset report scoped to its alerts; eval commit stamp +dirty test; checklist/review-fixes.md written first
- `89616da` — review-fixes: green — check_progress stdout UTF-8 guard; README 650 tests; subset results scope to in-scope alerts; .gitignore eval/**/rerun/; eval commit stamp +dirty when the tree is dirty; drop stale eval/rerun files
- `4c1ecc5` — review-fixes: PROGRESS — five-fix State/What's Done/history, correct the subprocess-fix claim, note eval/rerun removal; tick checklists/review-fixes.md (12/12)
- `efd6601` — pi-skill: finish-check SKILL.md written from the two real runs (checklist first, pre-work FAIL, tick on evidence, PASS is presence not truth)
- `72fbf4c` — gitignore-fix: ignore only eval/**/dry_run/, keep eval/rerun evidence committable; fix the review-fixes checklist line and PROGRESS; list 4c1ecc5 and efd6601
- `fe5cdb0` — test-cases-table: red — checklist + tests for scripts/test_cases_table.py (rows per alert, per-run verdict and confidence, MITRE expected vs observed, one-line miss notes, deterministic, committed file current)
- `f91d4e5` — test-cases-table: green — scripts/test_cases_table.py builds the deterministic per-alert table; docs/test-cases.md generated and committed; README links it; windows-compat write registry counts the new write
- `d041f32` — test-cases-table: PROGRESS + tick checklists/test-cases-table.md (7/7); list 72fbf4c, fe5cdb0, f91d4e5
- `d926504` — workflow-diagram: red — checklist + tests that PROJECT_BRIEF.md carries a mermaid flowchart naming every workflow stage in the brief's order
- `70afcdc` — workflow-diagram: green — PROJECT_BRIEF.md section 5 carries a mermaid flowchart in the brief's order; README 663 tests
- `671edbf` — workflow-diagram: PROGRESS + tick checklists/workflow-diagram.md (5/5); list d041f32, d926504, 70afcdc
- `47d50d4` — reasoning-tokens: red — checklist + tests for completion_tokens_details.reasoning_tokens (meter counts it, snapshot exposes it, format_tokens shows it, the trace carries it)
- `ce17136` — reasoning-tokens: green — TokenMeter counts completion_tokens_details.reasoning_tokens (0 when absent), snapshot exposes reasoning_tokens, format_tokens shows it, the trace llm_requests entry carries the per-request delta; README 669 tests
- `8147568` — reasoning-tokens: PROGRESS + tick checklists/reasoning-tokens.md (10/10); close open problem 16; list 671edbf, 47d50d4, ce17136
- `3acc90e` — assisted-scoring: red — checklist + tests for --assisted (answer mapping from the scenario, reviewer answers instead of cancelling, records marked, results.md keeps assisted runs in their own row set)
- `7b5aab9` — assisted-scoring: green — --assisted answers the one question from the ground-truth scenario (benign -> expected, attack -> suspicious, thin data -> don't know), marks records, and write_results_md keeps the assisted runs in their own section; README 676 tests
- `96cb6e1` — assisted-scoring: PROGRESS + tick checklists/assisted-scoring.md (11/11); close open problem 6; list 8147568, 3acc90e, 7b5aab9
- `10314db` — ci-pin: pin tests.yml Actions to commit SHAs (checkout v4.4.0, setup-python v5.6.0), same code as the tags today; Security Sweep 2 hardening (Jessica, 2026-11-06); list 96cb6e1
- `4410326` — competitor-ideas: red — checklist + tests pinning docs/competitor-ideas.md (10 candidate tasks, each citing the Vanta page it came from, each naming its files and why, list stays candidates not commitments, README links it)
- `2b24bf7` — competitor-ideas: green — docs/competitor-ideas.md: 10 candidate tasks from Vanta's public pages, each with the feature it came from and the fetched URL, its files and its size; Sprinto and Drata recorded as 403-blocked; kept as candidates, not commitments; README links it
- `6e4f44b` — competitor-ideas: PROGRESS + tick checklists/competitor-ideas.md (11/11); list 10314db, 4410326, 2b24bf7
- `b54c99b` — real-data: PROGRESS — record 8c79316
- `a6742fe` — torq-ideas: red — checklist + tests pinning six Torq candidates (Q1-Q6) in docs/competitor-ideas.md (source tab + torq.io URL each, files/why/Data it needs line each, list stays candidates not commitments, Q5 executes nothing)
- `8e6a591` — torq-ideas: green — docs/competitor-ideas.md: header names two sources (Vanta 2026-11-13, Torq 2026-11-25) and keeps candidates-not-commitments/read-only/synthetic; new Torq candidates section with six Q1-Q6 in Joe's order, each with its tab + torq.io URL, files, size, why it fits a read-only agent, and a Data it needs line; T1-T10 unchanged
- `5178581` — torq-ideas: PROGRESS + tick checklists/torq-ideas.md (11/11); list a6742fe, 8e6a591
- `ec5f75c` — real-data: REAL alerts no longer claim a successful sign-in
- (next) — real-data: PROGRESS — record ec5f75c, 5178581
