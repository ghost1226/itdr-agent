# Checklist — Vanta candidate ideas (2026-11-13)

Task: pull the ideas from the competitor-research run into this repo as a
candidate task list. Source is ~/itdr-competitor-research/findings.md: only
Vanta gave facts (Sprinto and Drata returned HTTP 403 on every page), so every
candidate in the list comes from a Vanta page that was actually fetched, named
with its URL. Nothing here is a commitment: Joe picks. No agent code changes.

- [ ] the candidate list is committed with its research provenance -> `../docs/competitor-ideas.md::Research date: 2026-11-13`
- [ ] it names the outside research folder and that only Vanta gave facts -> `../docs/competitor-ideas.md::itdr-competitor-research`
- [ ] it says in words that these are candidates, not commitments -> `../docs/competitor-ideas.md::Candidates, not commitments`
- [ ] ten numbered candidates, each naming the Vanta feature and its source URL -> `../docs/competitor-ideas.md::T10 —`
- [ ] every candidate names the files it would touch -> `../docs/competitor-ideas.md::Files it would touch`
- [ ] every candidate says why it fits a read-only agent -> `../docs/competitor-ideas.md::Why it fits`
- [ ] a test pins the list, its sources and the README link -> `../tests/test_competitor_ideas.py::def test_every_candidate_cites_a_vanta_source`
- [ ] README links the candidate list -> `../README.md::docs/competitor-ideas.md`
- [ ] PROGRESS.md records the task -> `../PROGRESS.md::competitor-ideas`
- [ ] the red and green commits are recorded in PROGRESS.md -> `../PROGRESS.md::competitor-ideas: red`
- [ ] full suite green and check_progress exits 0
