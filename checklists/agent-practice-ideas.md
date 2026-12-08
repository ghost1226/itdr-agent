# Checklist — agent-practice candidates P2 and P3 (2026-12-08)

Task: add two candidates from talks Jessica read on 2026-12-08 (Joe: "1 and
2", "yes do 1 and 2"): P2, a feature map of the GUI for coding agents (Lauren
Tan, Cursor), and P3, running the Adjudicator 3 times and flagging
disagreement (Stanford CS329A lecture 1). Candidates, not commitments:
read-only, synthetic data. Docs + tests only; no agent code.

- [x] the header names the agent-practice sources -> `../docs/competitor-ideas.md::Agent practice (2026-12-08)`
- [x] the section heading carries its date -> `../docs/competitor-ideas.md::Agent-practice candidates (2026-12-08)`
- [x] P2 names the GUI pages and AppTest -> `../docs/competitor-ideas.md::P2 — A feature map of the GUI for coding agents`
- [x] P3 keeps every code guard as the final word -> `../docs/competitor-ideas.md::P3 — Ask the Adjudicator more than once and flag disagreement`
- [x] both state that the agent executes nothing -> `../docs/competitor-ideas.md::executes nothing`
- [x] P1's test still pins P1 with more candidates below it -> `../tests/test_pqc_idea.py::names[:1] == ["P1"]`
- [x] tests pin P2 and P3 -> `../tests/test_pqc_idea.py::def test_p3_has_files_why_data_and_size_and_stays_offline`
- [x] README tests badge matches the suite -> `../README.md::tests-739-`
- [x] PROGRESS.md records the task and its commits -> `../PROGRESS.md::agent-practice-ideas: red`
- [x] full suite green and check_progress exits 0
