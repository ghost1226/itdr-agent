<div align="center">

# Countersign: Layer Zero

### An AI agent for ITDR (Identity Threat Detection and Response). It investigates. You countersign.

[![Try it in your browser](https://img.shields.io/badge/Try_it-in_your_browser-2ea44f?style=for-the-badge)](https://countersign-itdr.streamlit.app/)

![Python](https://img.shields.io/badge/Python-3.14-3776AB?style=flat-square&logo=python&logoColor=white) ![Streamlit](https://img.shields.io/badge/Streamlit-GUI-FF4B4B?style=flat-square&logo=streamlit&logoColor=white) ![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-C8102E?style=flat-square) ![Tests](https://img.shields.io/badge/tests-730-2ea44f?style=flat-square) [![tests](https://github.com/ghost1226/itdr-agent/actions/workflows/tests.yml/badge.svg)](https://github.com/ghost1226/itdr-agent/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

<sub>The browser demo runs in <b>offline mode</b>: no key, no model, synthetic data only. If it has been idle it may take about 30 seconds to wake up.</sub>

</div>

<br>

![The investigation screen: an MFA fatigue alert, the COMPROMISED verdict, the evidence tree and the agent's activity](docs/screenshots/investigation.png)

<table>
  <tr>
    <td width="50%" align="center"><img src="docs/screenshots/queue.png" alt="Identity incident queue with 10 alerts"><br><sub><b>Alert queue</b>: pick one, a few, or run them all</sub></td>
    <td width="50%" align="center"><img src="docs/screenshots/containment.png" alt="Containment step waiting for Approve, Edit or Reject"><br><sub><b>Your countersign</b>: approve, edit or reject every step</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/evidence-tree.png" alt="Evidence tree with the MFA-denied burst highlighted"><br><sub><b>Evidence tree</b>: every finding tied to the records behind it</sub></td>
    <td align="center"><img src="docs/screenshots/audit-log.png" alt="Audit log of runs and decisions"><br><sub><b>Audit log</b>: every run and every decision, written down</sub></td>
  </tr>
</table>

## About

An AI agent that investigates an identity alert (for example, a risky Microsoft Entra ID sign-in) the way a SOC analyst would. It pulls the user's profile, sign-ins, device trust, directory audits, and risk report. It turns that evidence into a dossier, gives a verdict (COMPROMISED, SUSPICIOUS, FALSE_POSITIVE, or INSUFFICIENT_DATA) with a confidence score and MITRE ATT&CK techniques, and recommends containment steps. **It executes nothing.** A human approves, edits, or rejects every step.

It runs on synthetic Entra ID data (fake `@contoso.com` tenant), not a real tenant. The why, the users, and the limits are in [`PROJECT_BRIEF.md`](PROJECT_BRIEF.md).

## What it does

1. **Investigator agent** (tool-calling loop): code first fetches the user's profile and seven days of sign-ins and directory audits, then the model decides which of 5 simulated Microsoft Graph tools to call, up to 8 calls of its own, retries a failed call once, then records the gap and keeps going. Dossier facts are copied from tool output, never written by the model. Risk indicators and MITRE techniques are derived in code, each tied to the evidence record it came from.
2. **Adjudicator agent** (one structured call): reads the dossier and returns the verdict, confidence, narrative, MITRE techniques, and containment steps with rollbacks.
3. **Orchestrator**: runs the two agents with the guardrails below and puts a human in charge of the outcome.

## Setup

Built and tested on Python 3.14.

macOS / Linux:

```bash
git clone https://github.com/ghost1226/itdr-agent.git
cd itdr-agent
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows (PowerShell or Command Prompt; `py` is the Python launcher that comes with python.org's installer):

```powershell
git clone https://github.com/ghost1226/itdr-agent.git
cd itdr-agent
py -3.14 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Git must be installed on either OS: every run records the current commit hash in its trace, and the tests create throwaway repos. Line endings are forced to LF by `.gitattributes`, and the code writes LF on every OS, so the committed fixtures regenerate byte for byte on Windows too. The suite runs on both `windows-latest` and `ubuntu-latest` in GitHub Actions (`.github/workflows/tests.yml`).

### Configure `.env`

```bash
cp .env.example .env        # macOS / Linux
copy .env.example .env      # Windows
```

Then edit `.env`:

```
OPENROUTER_API_KEY=sk-or-v1-your-key-here
TIMEOUT_SECONDS=120
```

- `OPENROUTER_API_KEY`: your own key from openrouter.ai (a free account works). `.env` is gitignored. Never commit it or paste it anywhere.
- `TIMEOUT_SECONDS`: total time limit per investigation (default 120). Time a person spends answering the agent's question is not counted.
- `EVAL_MODEL`: the model for the CLI, the GUI, the evaluation, and both live scripts. The default is `nvidia/nemotron-3-super-120b-a12b:free`; change it here to try another model. (`OPENROUTER_MODEL`, an older setting, still works for `scripts/run_investigator_live.py`.)

## Generate the synthetic data

The fixtures are already committed in `data/fixtures/`. To regenerate them:

```bash
python -m itdr_agent.data_generator
```

Same seed, byte-identical files: users, sign-ins, directory audits, 10 alerts, user context, and `ground_truth.jsonl`. The ground truth (expected verdict and techniques) is read only by the tests and the evaluation script. The agents never see it.

The 10 alerts: 5 attacks (impossible travel, MFA fatigue, anonymous IP, app consent after a risky sign-in, privilege escalation), 3 benign look-alikes (real travel, a ticket-backed role add, the company VPN), 1 thin-data case, and 1 unknown user.

## Optional: public real data (Splunk attack_data)

`data/fixtures_real/` is an optional second data set built from three public, anonymized Azure AD logs in [Splunk `attack_data`](https://github.com/splunk/attack_data) (Apache-2.0, Copyright Splunk Inc.), techniques `T1110.003` (password spraying) and `T1110.001` (password guessing). `REAL_001`–`REAL_003` come from the risk detections; `REAL_004` is derived from the sign-ins: the first successful sign-in whose IP differs from an earlier successful sign-in by the same user. It is **not used in the evaluation numbers**: `data/fixtures/` stays the default and the only source of the scores.

Regenerate it (deterministic, stdlib only — two runs give byte-identical files):

```bash
python scripts/import_splunk_azuread.py
```

Point an app or script at it with the `ITDR_FIXTURES_DIR` environment variable:

```bash
export ITDR_FIXTURES_DIR=data/fixtures_real   # macOS / Linux
set ITDR_FIXTURES_DIR=data\fixtures_real       # Windows (cmd)
```

When it is set, the fixture store loads `sign_ins.jsonl`, `risk_detections.jsonl`, `alerts.jsonl` (`REAL_001`–`REAL_004`), `users.jsonl`, and `directory_audits.jsonl` from that folder. A missing required file raises instead of silently falling back to the synthetic set. `risk_detections.jsonl` is optional; when present it feeds `get_risky_user_report`, so a user with a detection but no in-window sign-ins still gets a report.

The orchestrator's anonymization gate (`itdr_agent.orchestrator.ALLOWED_EMAIL_DOMAINS`) allows `splunkresearch.com` for this public set and still refuses every other non-synthetic domain.

## Run the tests

```bash
pytest
```

723 tests, no network, no API key needed. The model is mocked in every unit test.

## Run the demo

**Offline (no key, no tokens):**

```bash
python scripts/demo_orchestrator.py
```

**Live, with a real model and you as the reviewer:**

```bash
python -m itdr_agent --alert-id ALERT_001
```

The agent investigates, may ask you one question if it is unsure, then shows each containment step for you to approve, edit, or reject. Every decision is written to `logs/audit.jsonl`. Alert ids are `ALERT_001` to `ALERT_010`.

## Run the GUI

A local web page for the same agent: pick an alert from the queue, watch the investigation, answer its question, and approve, edit, or reject each containment step. It runs on your own computer with your own key; nothing is hosted.

```bash
pip install -r requirements-gui.txt
python -m streamlit run app.py
```

It opens at http://localhost:8501 as **Countersign: Layer Zero** (the brand and screens from the approved design: dark Night / Panel palette, Signal amber for the one primary action, IBM Plex type). The queue lists every alert with its severity and live status; an alert's page shows the alert line, a code-built headline, four cards (Verdict, Technique, Blast radius, Status), the evidence tree (user → baseline → burst → each sign-in, the rows behind a proved technique lit) with a replay scrubber, the agent's activity feed in plain words, the containment steps waiting for your countersign, and, once closed, the incident note, the narrative, each technique's evidence in readable lines, and the dossier and audit trail behind expanders. Pick a mode in the sidebar:

- **Offline demo:** no key, no model, no requests used. Scripted tool calls and a canned verdict, for trying the screens.
- **Live:** the real model with the key in your `.env` (never shown on the page). Each alert uses about 6 to 8 of a free account's 50 daily requests.

The Report shows the verdict, the MITRE techniques with the evidence behind each one, the steps you kept, a ready-to-paste incident note, the token use (`Tokens: … in / … out across N model calls`), and this run's lines from `logs/audit.jsonl`. The CLI prints the same token line after its report.

The header nav is live: **Queue** goes home, **Investigation** reopens the run you were on, **Audit log** opens the Audit log page. That page reads `logs/audit.jsonl` (live runs) and `logs/audit-mock.jsonl` (offline demo) into one table, oldest first: time, run, alert, event, the verdict or decision, and which file it came from. Filter by alert or event; **Audit log for this run** on a closed report shows that run's lines only (**All runs** clears it). The raw JSON lines sit behind an expander as a code block; a line that isn't valid JSON is counted and skipped, never shown.

### Several incidents at once

Select rows in the queue and press **Run selected**, or press **Run all**. The batch runs one alert at a time (only one is ever investigating, so a batch never bursts the free tier); a run that reaches you (a question or a containment step) is parked as **Waiting on you** and the batch moves on. Open a waiting row with **Open selected** and approve, edit, or reject as usual; **Back to queue** leaves it waiting. In live mode the queue shows what a batch will spend before it starts (about 6 to 10 requests per alert against a free account's 50 a day).

### Voice commands

The **Voice command** box on every page has a mic button and a typed fallback. Audio goes to a local whisper.cpp server and never leaves your machine; the words are parsed by code, not a model. Every command starts with the wake word **"z"**, said as the letter (Whisper may write it Z, Zee or Zed; all work); anything else is ignored.

| Say | Does |
|---|---|
| z run all | runs every alert in the queue |
| z run all high alerts (or medium / low / none) | runs every alert of that severity |
| z run all checked alerts | runs the rows ticked in the queue |
| z run 3 and 6 | runs ALERT_003 and ALERT_006 |
| z open alert 6 | opens ALERT_006 |
| z approve / z reject because … / z edit step 1 to … | read back on screen first; then **z yes** (or the Yes button) acts, **z no** cancels |
| z expected / z suspicious / z I don't know | answers the agent's one question |
| z skip | skips the question (no decision has been supplied) |
| z back | back to the queue |

Start the Whisper server once (the sidebar says whether it is reachable; typed commands work without it):

```bash
brew install whisper-cpp   # macOS, once; then download the model into ~/whisper-models/
whisper-server --host 127.0.0.1 --port 2022 -m ~/whisper-models/ggml-small.en.bin --inference-path /v1/audio/transcriptions
```

On Windows, download `whisper-bin-x64.zip` from a build-numbered whisper.cpp release (github.com/ggml-org/whisper.cpp/releases, tags like b5454; the v1.9.x tags carry no binaries), unzip it, put `ggml-small.en.bin` next to it, and run the same command with `whisper-server.exe` and the model's Windows path (for example `-m C:\whisper-models\ggml-small.en.bin`). The mic button itself is the browser's recorder, so it works on any OS.

`WHISPER_URL` in `.env` overrides the default `http://127.0.0.1:2022/v1/audio/transcriptions`.

Found a problem? Open an issue on the repo with what you clicked, what you expected, and what happened.

## Integration runs with a real model

Unit tests never call a model. These scripts do, so they spend free-tier requests. Run them by hand only:

```bash
# Investigator only: prints the dossier as JSON (uses EVAL_MODEL)
python scripts/run_investigator_live.py ALERT_001 > dossier.json

# Adjudicator only, on that dossier (model is optional)
python scripts/run_adjudicator_live.py dossier.json [model-id]
```

The full pipeline is `python -m itdr_agent` (above) or the evaluation (below).

## Architecture

```
 alert (allowlisted fields, wrapped as untrusted data)
   |
   v
 anonymization gate  -- stops if any email domain isn't the synthetic tenant's
   |
   v
 code pre-fetch: profile, 7 days of sign-ins, 7 days of directory audits
   |
   v
 critical gap? (no profile or no sign-ins) --yes--> INSUFFICIENT_DATA, no model call
   | no
   v
 INVESTIGATOR (tool loop, up to 8 calls of its own, retry once)
   |  tools: get_user_profile, get_sign_in_history, get_device_trust,
   |         get_directory_audits, get_risky_user_report
   |  -> dossier: facts from tool output, MITRE derived in code with evidence ids
   v
 ADJUDICATOR (one structured call)
   |  -> verdict, confidence, narrative, MITRE, containment steps + rollbacks
   v
 code guards: IP-range flag, confidence coercion, thin-evidence guard (its own
              7-day lookup), standard rollbacks, no containment on benign /
              unknown verdicts, action-claim flag, unsafe-rollback flag,
              MITRE claim check
   |
   v
 INSUFFICIENT_DATA or confidence < 0.7? --yes--> ask the analyst ONE question
   |                      (built by code: thin baseline / new country / default)
   |                                             -> at most one re-adjudication
   v
 HUMAN REVIEW: approve / edit / reject each containment step (click or voice)
   |
   v
 report + logs/audit.jsonl (every step, with a run id)
```

## Governance guardrails

- **Human in charge.** The agent only recommends. Every containment step needs a person's approve, edit, or reject, and the decision is logged.
- **Untrusted data stays data.** The alert, tool output, and analyst answers are wrapped in tagged blocks with `<` and `>` escaped, so a log field can't break out and give the model instructions. Tested with breakout probes.
- **No answer key in the model's path.** Alerts pass through a field allowlist; labels live in a separate file the agents never read.
- **No invented evidence.** Dossier facts come from tool output. Any MITRE technique the Adjudicator claims that isn't backed by evidence in the dossier is rejected in code.
- **No fake certainty.** Any verdict below 0.7 confidence is changed to INSUFFICIENT_DATA in code, and the analyst gets one question.
- **Hard limits.** 3 code pre-fetches, then 8 model-chosen tool calls, retry once, a 90-second cap per request, and a 120-second total per investigation. The audit line counts the model's calls, the pre-fetches and the guard's lookups separately.
- **No benign verdict on thin evidence.** A FALSE_POSITIVE with fewer than 3 sign-ins and no audits in the user's last 7 days (the thin-evidence guard counts them itself) becomes INSUFFICIENT_DATA and the analyst is asked; only an answer that supplies context switches the guard off.
- **No containment on benign or unknown verdicts.** Steps on a FALSE_POSITIVE or INSUFFICIENT_DATA move to recommended actions; a known one-way step (password reset, MFA re-register, session revoke) gets a standard safe rollback first, and any undo still unsafe is marked in the text.
- **An IP's address range is never evidence.** Reasoning that leans on a test, documentation or reserved range is flagged and logged.
- **Flags, never silent fixes.** Wording that claims a step was already executed, and rollbacks that would restore an old password or MFA setup, are flagged, shown as a warning to the reviewer, and logged. The verdict is left alone.
- **Synthetic data only.** No real tenant, users, or credentials.

## Free model check

Both models were verified as free (prompt and completion price 0) on OpenRouter's models API and model page before any live use:

| Use | Model | Context | Checked |
|---|---|---|---|
| Checkpoint 5 (first live checks) | `google/gemma-4-31b-it:free` | 262,144 tokens | checkpoint 5 (`230b571`) |
| Evaluation, and the default everywhere since 2026-10-16 | `nvidia/nemotron-3-super-120b-a12b:free` | 262,144 tokens | 2026-10-12 |

The evaluation switched to Nemotron because Gemma was rate-limited by its provider; on 2026-10-16 Nemotron became the default for the CLI and GUI too, after a GUI run hit the same Gemma limit. Free models can change or disappear, so results may not reproduce later. Free accounts get about 50 requests a day.

## Dependency audit

```bash
pip-audit -r requirements.txt
pip-audit -r requirements-gui.txt
```

Result on 2026-10-21: `requirements.txt` **no known vulnerabilities** (pytest, pydantic, faker, python-dotenv, httpx, openai, tenacity, pip-audit). `requirements-gui.txt`: streamlit's dependency pillow 12.3.0 carries 6 advisories fixed in 13.0.0, but every streamlit through 1.66.0 requires `pillow<13`; accepted for now because the GUI binds to localhost and never opens an image, and a test trips the day streamlit allows 13 (see the note in `requirements-gui.txt`).

## How we evaluated it

Full results: [`eval/final/results.md`](eval/final/results.md) (both halves combined). Raw runs: `eval/final/raw.jsonl`. Each person's half is in `eval/` and `eval/partner/`.

- **Model:** `nvidia/nemotron-3-super-120b-a12b:free`, temperature 0.
- **Runs:** all 10 alerts x 3 runs each = 30 runs, each through the full orchestrator, split across two people's free accounts.
- **Scoring:** a scripted reviewer approves every step and cancels every question, so the numbers show the agent without analyst help.
- **Metrics:** exact verdict accuracy (failed runs count as wrong), majority-of-3 per alert, attack-vs-benign detection, false positives, MITRE precision and recall, run-to-run agreement, and tokens, seconds, and requests per run.
- **Provenance (added 2026-10-23):** each `raw.jsonl` record carries the model, the UTC day, and the code version (short commit hash), so a score can be tied back to the commit that produced it. The locked 30-run `eval/final/` predates this field; the re-runs record it.

**Results: 30 of 30 runs, 0 failed.** Exact verdict accuracy 80.0%, majority-of-3 80% (8 of 10 alerts), attack-vs-benign detection 100%, 0 of 9 benign runs flagged, MITRE precision 100% and recall 83.3%, agreement 93.3%, about 44 seconds per run. Two alerts were wrong by majority. On the thin-data alert, the model said FALSE_POSITIVE at 0.90+ confidence in all 3 runs instead of INSUFFICIENT_DATA; it treated missing evidence as proof that nothing happened. On the app-consent alert, it said SUSPICIOUS in 2 of 3 runs because the Investigator didn't pull the consent record. The full write-up is in the brief.

### After-fix check

After the evaluation, two fixes went in for the thin-data miss: a code guard that turns a FALSE_POSITIVE on too little history (fewer than 3 sign-ins and no audits in the user's last 7 days) into INSUFFICIENT_DATA, and the guard counting that history itself instead of trusting the window the model asked for. `eval/after-fix/` re-runs every alert **once** on the fixed code: 10 of 10 correct, 0 false positives, MITRE precision and recall 100%. The thin-data alert now comes back INSUFFICIENT_DATA, and the benign VPN alert is no longer flipped by the guard. One run per alert shows the fixes work; it is not a new accuracy number. The 30-run results above stay the headline.

### Reproduce it

```bash
python scripts/evaluate.py --dry-run                 # offline, no key, writes eval/dry_run/
python scripts/evaluate.py --live                    # real model; run once per day until 0 pending
python scripts/evaluate.py --live --alerts ALERT_001 ALERT_002   # only some alerts
python scripts/evaluate.py --live --eval-dir eval/partner        # a second person's half
python scripts/evaluate.py --combine eval eval/partner           # merge into eval/final/
python scripts/rerun.py --dry-run                    # offline check of the re-run plan
python scripts/rerun.py --live                       # ALERT_006 x3, ALERT_004 x3, ALERT_009, ALERT_010
```

`scripts/rerun.py` is the one-command re-check of the four post-fix alerts (the two model misses and the two guard cases). It shares the same daily budget and resume state as the evaluation, writes `eval/rerun/`, and prints each alert's per-run verdict against the ground truth.

A bare `python scripts/evaluate.py` refuses to run, so free requests are never spent by accident. Each session stays under 45 requests (worst case reserved before each run), and stops cleanly on a rate limit. The next session picks up where it stopped.

## More

- [`docs/competitor-ideas.md`](docs/competitor-ideas.md): candidate tasks borrowed from Vanta's public pages (Sprinto and Drata were bot-blocked) — candidates only, Joe picks.
- [`docs/test-cases.md`](docs/test-cases.md): every alert, expected vs observed — per-run verdict and confidence, MITRE expected vs observed, and a note for each miss (generated by `scripts/test_cases_table.py`).
- [`PROJECT_BRIEF.md`](PROJECT_BRIEF.md): the problem, users, why an agent, comparison with Microsoft's own tools, limits and risks.
- [`PLAN.md`](PLAN.md): the build plan, checkpoint by checkpoint.
- [`PROGRESS.md`](PROGRESS.md): what was built, commit by commit, and the mistakes log.
