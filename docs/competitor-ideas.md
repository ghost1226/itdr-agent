# Candidate tasks — ideas from competitor research (Vanta and Torq)

This list now has two sources:

- **Vanta (2026-11-13).** Research date: 2026-11-13. Source: the
  competitor-research run in `~/itdr-competitor-research` (`BRIEF.md`,
  `findings.md`, `fetch-log.txt`, `raw/`). That run read **public marketing
  pages only** (`curl -sL`, normal browser User-Agent, no logins, no forms, no
  APIs), 25 of its 45 allowed fetches. Only **Vanta** gave facts (15/15 fetches,
  HTTP 200); **Sprinto** and **Drata** returned HTTP **403** on every page,
  including their own `robots.txt` and terms pages, so they contributed no
  findings and no candidates. Nothing below comes from a page we did not fetch.
- **Torq (2026-11-25).** Jessica read the **Torq AI SOC Platform** section of
  the Torq home page (https://torq.io/) in Chrome on 2026-11-25; the section
  has seven tabs. The six Q candidates in the "Torq candidates (2026-11-25)"
  section below come from that page, paraphrased, with no quote invented.
- **Post-quantum (2026-12-08).** Not a competitor: Joe asked for a feature
  that helps with the move to post-quantum cryptography. The P1 candidate in
  the "Post-quantum candidates (2026-12-08)" section below cites MITRE ATT&CK,
  Microsoft Learn and NIST, which Jessica searched on 2026-12-08.
- **Agent practice (2026-12-08).** Not competitors: P2 comes from a talk by
  Lauren Tan (Cursor) on getting agents to verify their own work, P3 from
  lecture 1 of Stanford CS329A (self-improving AI agents); Jessica read both
  transcripts on 2026-12-08 and paraphrased them, with no quote invented.

**Candidates, not commitments.** Joe picks. Nothing here is on the build plan,
nothing here changes the agent: it stays **read-only**, it still runs on
**synthetic data**, and no candidate asks for the real tenant. Where a candidate
needs a Microsoft Graph field name or enum, that field must pass the
`graph-field-check` skill before it is used.

There are no facts in this file, only proposals. The Vanta quotes and URLs are
the facts, and they live in `~/itdr-competitor-research/findings.md`.

---

## T1 — Evidence lines that name their source object and fetch time

- **Inspired by:** Vanta audit evidence — "Only Vanta provides auditors access to
  test source data so auditors can verify automated testing—no screenshots
  required." Source: https://www.vanta.com/products/audit
- **What:** today `mitre_attack_evidence` links a technique to evidence ids, but
  a reviewer cannot tell which Graph object or fetch produced the line. Add the
  source object id (sign-in id, audit id, device id) and the fetch timestamp to
  each dossier evidence line, so any verdict can be re-checked without re-running.
- **Why it fits:** a read-only agent can afford to cite everything; the value is
  the citation, not the action.
- **Files it would touch:** `itdr_agent/schemas.py`, `itdr_agent/tools.py`,
  `itdr_agent/investigator.py`, `itdr_agent/adjudicator.py`, `tests/`.
- **Size:** M.

## T2 — Flag accounts with no matching personnel record

- **Inspired by:** Vanta ownership tests — "Detect newly created accounts in your
  systems and flag them when they're not connected to personnel in your
  organization." Source: https://www.vanta.com/products/personnel-access
- **What:** a risky sign-in on an account with no personnel/HR match (guest,
  stale, service, contractor) is a stronger signal than one on a normal
  employee. Add that as a documented dossier factor for the synthetic users.
- **Why it fits:** pure lookup over data the agent already reads; it sharpens
  prioritisation without any write.
- **Files it would touch:** `itdr_agent/data_generator.py`,
  `itdr_agent/sim_api.py`, `itdr_agent/schemas.py`, the Investigator prompt,
  `tests/`.
- **Size:** M. Needs `graph-field-check` for the user field used to express it
  (`employeeType`, `accountEnabled`, guest `userType`).

## T3 — Put MFA posture in the verdict, not just the sign-in

- **Inspired by:** Vanta MFA tests — "Ensure MFA is enabled across your critical
  systems with Vanta's automated tests." Source:
  https://www.vanta.com/products/personnel-access
- **What:** state, as a citable dossier line, whether MFA is registered/enforced
  for the alerting user and how this sign-in authenticated (`mfaDetail` is
  already in the fixtures). The Adjudicator then reasons about a password-only
  success instead of re-deriving it.
- **Why it fits:** the evidence already exists in the data; this is a read plus a
  clearer verdict, and it gives the ATT&CK mapping a second leg.
- **Files it would touch:** `itdr_agent/schemas.py`, `itdr_agent/investigator.py`,
  the Adjudicator prompt, `tests/`.
- **Size:** S–M. Confirm the `mfaDetail` / `authenticationRequirement` names with
  `graph-field-check` (some are beta-only).

## T4 — Offboarding timeline check

- **Inspired by:** Vanta access removal — "Monitor that system access is removed
  as a part of the offboarding process." Source:
  https://www.vanta.com/products/personnel-access
- **What:** if the alerting user was disabled, deleted or removed from a role
  shortly before the risky sign-in, say so from the directory audits and treat it
  as a compromise indicator (or the opposite, if the sign-in predates the
  offboarding).
- **Why it fits:** it is a time-ordered read of audits the agent already pulls,
  and it uses the existing 168 h window.
- **Files it would touch:** `itdr_agent/data_generator.py` (one offboarding
  scenario), `itdr_agent/investigator.py`, `itdr_agent/schemas.py`,
  `data/fixtures/`, `tests/`.
- **Size:** M.

## T5 — Scheduled re-check instead of a one-shot verdict

- **Inspired by:** Vanta continuous monitoring — "Automated hourly tests provide
  visibility into your security and compliance posture; real-time alerts."
  Source: https://www.vanta.com/solutions/continuous-trust
- **What:** re-run the same read-only investigation after a fixed interval and
  escalate SUSPICIOUS → COMPROMISED if new risky sign-ins appeared, keeping both
  verdicts and the delta in the audit log.
- **Why it fits:** the agent already writes a trace per run; a second run is the
  same code path with a schedule around it.
- **Files it would touch:** `itdr_agent/orchestrator.py`,
  `itdr_agent/gui_run.py`, `app.py`, `tests/`.
- **Size:** L. Biggest candidate here; needs a decision on where the schedule
  lives before any code.

## T6 — Cross-map each finding to an internal identity control, next to ATT&CK

- **Inspired by:** Vanta cross-mapping controls across frameworks so the work is
  done once, and mapping custom controls to a library of automated tests.
  Sources: https://www.vanta.com/products/automated-compliance,
  https://www.vanta.com/vanta-platform
- **What:** keep the ATT&CK mapping and add a small, code-owned identity-control
  library (e.g. "privileged role add without ticket", "MFA not enforced"),
  so the same evidence is reusable in reports and cannot be invented by the
  model.
- **Why it fits:** the repo's existing rule is that the model may only name
  techniques backed by evidence; a code-owned control library extends that rule
  rather than loosening it.
- **Files it would touch:** new `itdr_agent/controls.py`, `itdr_agent/schemas.py`,
  `itdr_agent/adjudicator.py`, `docs/`, `tests/`.
- **Size:** M.

## T7 — Keep the AI advisory, cited, and switch-off-able

- **Inspired by:** Vanta AI's "Just review and submit!" questionnaire flow and
  the MSA clause "Customer will have the ability to disable AI Features within
  the Services at the admin level for all Authorized Users." Sources: https://www.vanta.com/products/ai,
  https://www.vanta.com/legal/terms
- **What:** tighten the pattern the project already has (containment needs a
  human countersign) into two explicit guarantees: every AI-suggested step
  carries its provenance, and an operator-level switch can turn the model off
  and still get the dossier plus the guards.
- **Why it fits:** it is the project's existing governance story, made explicit
  and testable rather than assumed.
- **Files it would touch:** `app.py`, `itdr_agent/human.py`,
  `itdr_agent/schemas.py`, `README.md` (governance section), `tests/`.
- **Size:** S.

## T8 — A missing-source self-check before the verdict

- **Inspired by:** Vanta AI's "second set of eyes" — "instantly verify your
  evidence and documentation, and get clear, actionable feedback if anything's
  missing." Source: https://www.vanta.com/products/ai
- **What:** before the Adjudicator's verdict, list which expected sources never
  returned data (no devices, no audits, no risk report) and say so in the
  dossier. It already returns INSUFFICIENT_DATA on thin evidence; this makes the
  reason explicit and per-source.
- **Why it fits:** it strengthens the guard that is already in code
  (`apply_thin_evidence_guard`) and keeps the agent from guessing.
- **Files it would touch:** `itdr_agent/adjudicator.py`,
  `itdr_agent/investigator.py`, `itdr_agent/schemas.py`, `tests/`.
- **Size:** S–M.

## T9 — A redacted, shareable investigation status

- **Inspired by:** Vanta Trust Center showing passing controls in real time as
  outward-facing evidence; access reviews with "dashboards to manage, measure,
  and share results with auditors." Sources:
  https://www.vanta.com/products/automated-compliance,
  https://www.vanta.com/products/personnel-access
- **What:** emit a read-only status artifact per incident (alert id, verdict,
  evidence gathered, techniques, containment status) with UPNs and IPs redacted,
  for a SOC lead or auditor who must not see raw sign-in logs.
- **Why it fits:** the run trace and audit log already hold the data; this is a
  projection, generated by code so it cannot leak the raw records.
- **Files it would touch:** a renderer under `scripts/` or
  `itdr_agent/summary.py`, `docs/`, `tests/`.
- **Size:** M.

## T10 — Use Entra group/role membership to prioritise

- **Inspired by:** Vanta identity-scoping — "Identity provider-controlled
  scoping" and "Identity provider group import." Source:
  https://www.vanta.com/pricing
- **What:** an alert involving a privileged or sensitive group is worth more
  attention than the same alert on a standard user; read the user's group and
  role membership and reflect it in the dossier and the queue ordering.
- **Why it fits:** it is one more read of the directory the agent already has,
  and it makes the alert queue more honest about impact.
- **Files it would touch:** `itdr_agent/data_generator.py`,
  `itdr_agent/sim_api.py`, `itdr_agent/schemas.py`, `app.py`, `tests/`.
- **Size:** M. Needs `graph-field-check` for the membership fields.

---

## If Joe picks three

My suggestion, cheapest useful first: **T3** (the data is already in the
fixtures and it visibly improves every verdict), **T1** (makes the existing
evidence auditable, which is the project's stated theme), **T8** (extends the
guards the code already has, so it is low-risk). T5 is the most interesting and
the most expensive; it should wait for a schedule decision.

## Not found in the research (so not candidates)

- Sprinto and Drata: no product facts at all — HTTP 403 (Cloudflare) on every
  page, including `robots.txt`. No ToS quote available.
- Vanta: no public prices (tiers named, "contact sales"); no dedicated
  privileged-access-management product; no explicit human-approval gate for the
  Vanta AI Agent's own actions beyond "review and submit"; Entra ID and Google
  Workspace were only inferable from sitemap URLs, not read (fetch cap reached).
- Details and quotes: `~/itdr-competitor-research/findings.md`.

---

## Torq candidates (2026-11-25)

Jessica read the **Torq AI SOC Platform** section of the Torq home page
(https://torq.io/) in Chrome on 2026-11-25. The section lists seven tabs:
Triage, Manage, Investigate, Respond, Threat Hunt, Report, Context. Six
candidates follow, in Joe's ranking (Q1-Q6). The facts below are paraphrased
from that page; no quote is invented. **Candidates, not commitments** — the
agent stays **read-only** and on **synthetic data**. Where a candidate needs a
Microsoft Graph field, that field must pass the `graph-field-check` skill before
use.

## Q1 — Case memory: store the reason an analyst overrode a verdict

- **Inspired by:** Torq AI SOC Platform — Triage and Context tabs. Source:
  https://torq.io/
- **What:** when an analyst overrides a verdict or rejects a containment step,
  store the reason; on a new alert with the same user, IP or MITRE technique,
  show the past decision and reason to the analyst and the Adjudicator. Builds
  on the existing review step in `itdr_agent/human.py`.
- **Why it fits a read-only agent:** it records and re-surfaces past human
  decisions; it never acts on the tenant.
- **Files it would touch:** `itdr_agent/human.py`, `itdr_agent/orchestrator.py`,
  `itdr_agent/schemas.py`, `itdr_agent/adjudicator.py`, `tests/`.
- **Data it needs:** ITDR's own records (no Graph needed).
- **Size:** M.

## Q2 — Hunt advisor + hunt run

- **Inspired by:** Torq AI SOC Platform — Threat Hunt tab. Source:
  https://torq.io/
- **What:** the analyst asks what to focus on hunting; the agent ranks 3 hunt
  hypotheses from evidence it can see (techniques seen in recent alerts and
  cases, techniques ITDR has no detection for yet, repeat users and IPs), each
  with why and which data it would check; the analyst picks one and a hunt run
  searches all users' sign-ins and directory audits for that pattern. Every
  hypothesis must cite its evidence, the same rule as verdicts. Joe's own idea,
  merged with Torq's Threat Hunt tab.
- **Why it fits a read-only agent:** it ranks and searches over reads; the
  analyst picks the hunt and nothing is changed.
- **Files it would touch:** `itdr_agent/orchestrator.py`, `itdr_agent/sim_api.py`,
  `itdr_agent/schemas.py`, a new hunt module under `itdr_agent/`, `tests/`.
- **Data it needs:** the hunt run needs tenant-wide sign-ins
  (`GET /auditLogs/signIns`, `AuditLog.Read.All`, Entra ID P1 or P2) and
  directory audits (`GET /auditLogs/directoryAudits`, `AuditLog.Read.All`, no
  license stated); retention is 7 days on Free, 30 on P1/P2. Note: live tenant on hold (PROGRESS / Joe's Graph plan); synthetic fixtures until then.
- **Size:** L.

## Q3 — Group duplicate alerts

- **Inspired by:** Torq AI SOC Platform — Triage tab. Source: https://torq.io/
- **What:** batch mode groups alerts on the same user within a window into one
  case instead of separate investigations.
- **Why it fits a read-only agent:** grouping is a read over alerts the agent
  already has; no tenant write.
- **Files it would touch:** `itdr_agent/orchestrator.py`, `itdr_agent/gui_run.py`,
  `app.py`, `tests/`.
- **Data it needs:** ITDR's own records (no Graph needed).
- **Size:** M.

## Q4 — Case board

- **Inspired by:** Torq AI SOC Platform — Manage tab. Source: https://torq.io/
- **What:** case status (open, assigned, closed), owner and notes; best built
  after Q1 because the memory lives in the cases.
- **Why it fits a read-only agent:** it is a view over case records; the agent
  writes no tenant data.
- **Files it would touch:** `app.py`, `itdr_agent/human.py`,
  `itdr_agent/orchestrator.py`, `tests/`.
- **Data it needs:** ITDR's own records (no Graph needed).
- **Size:** M.

## Q5 — Approved containment exported as commands

- **Inspired by:** Torq AI SOC Platform — Respond tab. Source: https://torq.io/
  Torq's autonomous remediation is deliberately **not** adopted.
- **What:** after the analyst approves a step, write the exact command and its
  rollback for a person to run; the agent still executes nothing (PROJECT_BRIEF
  C2). Risk note: every command must be checked against Microsoft Learn before
  use; it cannot be proven on synthetic data.
- **Why it fits a read-only agent:** it produces text for a human to run; the
  agent still executes nothing.
- **Files it would touch:** `itdr_agent/human.py`, `itdr_agent/summary.py`,
  `app.py`, `docs/`, `tests/`.
- **Data it needs:** no Graph read (the command is written from the approved
  step, not from tenant data).
- **Size:** M.

## Q6 — Stakeholder summary

- **Inspired by:** Torq AI SOC Platform — Report tab. Source: https://torq.io/
- **What:** a short what-happened / what-we-did summary for a manager; overlaps
  T9, may be one build with it.
- **Why it fits a read-only agent:** it is a projection of records the agent
  already wrote, generated by code.
- **Files it would touch:** `itdr_agent/summary.py`, `scripts/`, `docs/`,
  `tests/`.
- **Data it needs:** ITDR's own records (no Graph needed).
- **Size:** S.

---

## Drata SOC 2 / SOC analyst framework

The points below were supplied by Joe from Drata's SOC 2 marketing material
(sources: https://soc2auditors.org/insights/drata-soc-2/,
https://drata.com/frameworks/soc-2). They are paraphrased; no quote is
invented. **Candidates, not commitments** — the agent stays **read-only** and on
**synthetic data**.

## D1 — Map each investigation to SOC 2 trust criteria

- **Inspired by:** Drata SOC 2 — company infrastructure must meet the standards
  of security, availability, confidentiality, processing integrity, and privacy.
- **What:** add the five SOC 2 trust criteria as tags on dossier evidence lines
  and let the Adjudicator note which criteria are implicated (e.g.,
  confidentiality / privacy for data-exfiltration patterns, availability for
  unusual volume that could indicate denial-of-service).
- **Why it fits a read-only agent:** pure tagging of evidence that already
  exists; no tenant write.
- **Files it would touch:** `itdr_agent/schemas.py`,
  `itdr_agent/investigator.py`, `itdr_agent/adjudicator.py`, `tests/`.
- **Size:** S–M.

## D2 — Automated evidence collection with source attribution

- **Inspired by:** Drata — automated evidence collection.
- **What:** ensure every evidence line is fetched by code, not generated by the
  model, and carries the exact Graph object id and fetch timestamp.
- **Why it fits a read-only agent:** it strengthens auditability without adding
  any action on the tenant.
- **Files it would touch:** `itdr_agent/tools.py`, `itdr_agent/schemas.py`,
  `tests/`.
- **Size:** S–M.
- **Note:** overlaps T1; consider merging.

## D3 — Continuous control monitoring for identity controls

- **Inspired by:** Drata — continuously monitors controls around the firm's
  trust criteria.
- **What:** run the read-only investigation on a schedule and compare control
  state over time (e.g., MFA enforcement rate, privileged role additions without
  ticket) rather than evaluating only one-shot alerts.
- **Why it fits a read-only agent:** it is the same code path repeated; no
  tenant write.
- **Files it would touch:** `itdr_agent/orchestrator.py`, `app.py`, `tests/`.
- **Size:** L.
- **Note:** overlaps T5; consider merging.

## D4 — Single workspace for all investigation evidence

- **Inspired by:** Drata — centralizes evidence in a single workspace.
- **What:** a single code-generated dossier object that the Investigator,
  Adjudicator, human reviewer, and summary renderer all read from, so evidence
  is not duplicated or hidden in prompt context.
- **Why it fits a read-only agent:** it is a projection of records the agent
  already produces.
- **Files it would touch:** `itdr_agent/schemas.py`,
  `itdr_agent/investigator.py`, `itdr_agent/adjudicator.py`,
  `itdr_agent/summary.py`, `tests/`.
- **Size:** M.
- **Note:** overlaps T9 and Q6; consider merging.

---

## Post-quantum candidates (2026-12-08)

Joe asked for an ITDR feature that helps with post-quantum cryptography
(PQC). Open-source PQC scanners already cover TLS endpoints and source code;
none found covers identity credentials, which is where this agent already
looks. **Candidates, not commitments** — the agent stays **read-only** and on
**synthetic data**.

## P1 — Quantum-vulnerable credentials added to apps

- **Inspired by:** MITRE ATT&CK T1098.001, Additional Cloud Credentials
  (https://attack.mitre.org/techniques/T1098/001/): attackers add their own
  certificate or secret to an app or service principal to keep access. NIST
  IR 8547 deprecates RSA and elliptic-curve keys at 112-bit security in
  2030 and disallows them in 2035.
- **What:** two parts. (1) Detection: a synthetic `directoryAudit` with the
  activity "Add service principal credentials" (or "Update application –
  Certificates and secrets management"); the Investigator flags it as possible
  persistence (T1098.001) when the actor or timing is unusual, since routine
  rotation by admins or pipelines is the common false positive. (2) Crypto
  posture: for the certificate that was added, the report states its key
  algorithm and size (for example RSA-2048 or EC P-256), marks it
  quantum-vulnerable, and gives the IR 8547 dates. A later step could list
  every app's certificate credentials the same way (an identity crypto
  inventory).
- **Why it fits a read-only agent:** it reads audit records and certificate
  metadata and writes a finding; the agent executes nothing (PROJECT_BRIEF
  C2) and never rotates a key. Any key change stays a recommendation for a
  human.
- **Files it would touch:** `itdr_agent/data_generator.py`,
  `data/fixtures/` (new synthetic alert, audit and app records + ground
  truth), `itdr_agent/fixture_store.py`, `itdr_agent/investigator.py`,
  `itdr_agent/summary.py`, `app.py`, `tests/`.
- **Data it needs:** `directoryAudits` (already loaded) plus the app's or
  service principal's `keyCredentials` (type `AsymmetricX509Cert`, usage
  `Verify`, `key` = the Base64 certificate, from which the key type and size
  are read). Both are Microsoft Graph names and must pass the
  `graph-field-check` skill before any code uses them. Synthetic only; a live
  tenant read would need an application-read permission and stays on hold.
- **Size:** M.

---

## Agent-practice candidates (2026-12-08)

From Lauren Tan's talk on trusting coding agents (Cursor; transcript read by
Jessica on 2026-12-08): an agent that can open the real app and check its own
change is one you can trust; without that, the human is the verifier and the
bottleneck. **Candidates, not commitments** — the agent stays **read-only** and
on **synthetic data**.

## P2 — A feature map of the GUI for coding agents

- **Inspired by:** Lauren Tan's "feature map": one file that tells a coding
  agent where every feature of the app lives, how a user reaches it, and which
  element to select, so a vague report ("the audit page looks wrong") leads
  straight to the right page and code.
- **What:** `docs/feature-map.md` listing each page of the Streamlit GUI (the
  nav has Queue, Investigation, Audit log; plus the Investigation panels such as
  the evidence tree and "Containment: your countersign"), how to reach it, the
  widget keys an `AppTest` run can press (e.g. `nav_queue`), the function in
  `app.py` that draws it, and the test that covers it. A test fails when a nav
  button or page is added without a feature-map entry, so the map cannot drift.
  A coding agent (Pi, Claude) reads it before any GUI fix and checks the fix
  with Streamlit's `AppTest` runner, which needs no browser or server.
- **Why it fits a read-only agent:** it is documentation and a test for the
  developers' agents; the ITDR agent itself is unchanged and still
  executes nothing (PROJECT_BRIEF C2).
- **Files it would touch:** `docs/feature-map.md`, `tests/test_app.py` (or a
  new `tests/test_feature_map.py`), `AGENTS.md` (one line: read the map first),
  `README.md` link.
- **Data it needs:** none beyond the repo: page names and widget keys come from
  `app.py`; runs use the committed synthetic fixtures.
- **Size:** S.

## P3 — Ask the Adjudicator more than once and flag disagreement

- **Inspired by:** the "large language monkeys" result covered in lecture 1 of
  Stanford CS329A (cs329a.stanford.edu): asking a model the same question many
  times and letting a verifier pick the answer beats asking once, because one
  answer hides how unsure the model is.
- **What:** an opt-in setting (default off) that runs the Adjudicator 3 times
  on the same dossier. Every report still passes through all the existing code
  guards (confidence, thin evidence, MITRE support, no-containment, rollbacks).
  If the 3 verdicts agree, the report is shown as today. If they disagree, the
  alert is marked "verdicts disagree" with the 3 verdicts side by side, its
  verdict becomes INSUFFICIENT_DATA, and it goes to the analyst first.
  Disagreement is a cheap signal of a low-confidence call that the model's own
  confidence number can miss.
- **Why it fits a read-only agent:** it only adds reads of the same dossier
  and one more label for the analyst; the agent still executes nothing
  (PROJECT_BRIEF C2), and the code guards stay the final word.
- **Files it would touch:** `itdr_agent/orchestrator.py` (the repeat and the
  vote), `itdr_agent/schemas.py` (the disagreement field), `app.py` (the
  label), `scripts/evaluate.py` (agreement rate on the eval set), tests.
- **Data it needs:** none new: the same dossier, 3 model calls instead of 1
  (about 3x the tokens on that alert; the token meter shows it). Tested on the
  committed synthetic fixtures with a scripted model, so the suite stays
  offline.
- **Size:** M.


## P4 — Offline triage with a local security model

- **Inspired by:** an Instagram post (@kerem.tech, saved 2026-12-08) listing
  free local security models. The one that fits ITDR is Foundation-Sec-8B,
  Cisco Foundation AI's security model, built for SOC work such as alert
  triage (huggingface.co/fdtn-ai/Foundation-Sec-8B).
- **What:** an opt-in setting (default off) that points the Adjudicator at a
  model running on the analyst's own machine through Ollama's
  OpenAI-compatible endpoint, instead of the hosted API. No API key, and no
  alert data leaves the machine. Every report still passes through all the
  existing code guards (confidence, thin evidence, MITRE support,
  no-containment, rollbacks); the eval set measures how its verdicts compare
  with the hosted model's before anyone relies on it.
- **License, checked 2026-12-08:** the base model's Hugging Face card lists
  Apache 2.0, and it is built on Meta's Llama 3.1 8B, so the
  Llama 3.1 Community License also applies to the base. The Instruct variant's card has
  shown a different license ("other"), so each variant is checked on its own
  card before use. Audit the download (source, checksum, no install scripts)
  before it runs.
- **Why it fits a read-only agent:** it changes only where the model runs,
  not what the agent may do; the agent still executes nothing (PROJECT_BRIEF
  C2), and the code guards stay the final word.
- **Files it would touch:** `itdr_agent/config.py` (the setting and the local
  endpoint), `itdr_agent/__main__.py` (the client's `base_url`, today
  OpenRouter), `scripts/evaluate.py` (local vs hosted agreement), README
  (setup), tests.
- **Data it needs:** none new: the same dossiers, on the committed synthetic
  fixtures. The model is a multi-GB download (size to be measured at setup),
  so the test suite uses a scripted model and stays offline.
- **Size:** M.
