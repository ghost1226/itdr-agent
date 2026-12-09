# Checklist — local-model candidate P4 (2026-12-08)

Task: add a candidate from an Instagram save Jessica reviewed on 2026-12-08
(Joe: "yes" to adding Foundation-Sec-8B to the ideas list): P4, an opt-in
offline mode that runs the Adjudicator on a local security model through
Ollama. Candidate, not a commitment: read-only, synthetic data, nothing
downloaded. Docs + tests only; no agent code.

- [ ] P4 names the model, its maker and its license terms -> `../docs/competitor-ideas.md::P4 — Offline triage with a local security model`
- [ ] P4 keeps every code guard as the final word -> `../docs/competitor-ideas.md::Llama 3.1 Community License`
- [ ] P4 states that the agent executes nothing -> `../docs/competitor-ideas.md::executes nothing`
- [ ] P3's test stops at the next candidate -> `../tests/test_pqc_idea.py::def _p4`
- [ ] tests pin P4 -> `../tests/test_pqc_idea.py::def test_p4_has_files_why_data_and_size_and_stays_offline`
- [ ] README tests badge matches the suite -> `../README.md::tests-741-`
- [ ] PROGRESS.md records the task and its commits -> `../PROGRESS.md::local-model-idea: red`
- [ ] full suite green and check_progress exits 0
