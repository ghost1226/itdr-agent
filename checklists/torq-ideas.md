# Checklist — Torq candidate ideas (2026-11-25)

Task: add six Torq-inspired candidates (Q1-Q6, Joe's ranking) to the repo's
candidate list, paraphrased from the Torq home page's "Torq AI SOC Platform"
section (Jessica read it in Chrome on 2026-11-25). The list keeps the Vanta
T1-T10 section exactly, updates its header to name both sources, and stays
candidates, not commitments: read-only, synthetic data. Docs + tests only; no
agent code.

- [x] the header says the list now has two sources, Vanta and Torq -> `../docs/competitor-ideas.md::Vanta and Torq`
- [x] the Torq section heading carries its date -> `../docs/competitor-ideas.md::Torq candidates (2026-11-25)`
- [x] the Torq source page URL is cited -> `../docs/competitor-ideas.md::https://torq.io/`
- [x] six Q candidates, in Joe's order -> `../docs/competitor-ideas.md::Q1 — Case memory` `../docs/competitor-ideas.md::Q6 — Stakeholder summary`
- [x] every Q names the Torq tab it came from -> `../docs/competitor-ideas.md::Threat Hunt`
- [x] every Q has a Data it needs line -> `../docs/competitor-ideas.md::Data it needs`
- [x] Q5 states that the agent executes nothing -> `../docs/competitor-ideas.md::executes nothing`
- [x] a test pins the Torq list, its sources and Q5 -> `../tests/test_torq_ideas.py::def test_q5_keeps_the_agent_from_executing_anything`
- [x] PROGRESS.md records the Torq task -> `../PROGRESS.md::torq-ideas`
- [x] the red and green commits are recorded in PROGRESS.md -> `../PROGRESS.md::torq-ideas: red`
- [x] full suite green and check_progress exits 0
